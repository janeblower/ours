//! The clients of the running configuration with what each does now: whether it is connected,
//! when it last was, what it moved since the process started.
use ours_api::config::Config;
use ours_json::{Member, Node, Value};
use ours_kernel::Instance;
use ours_tracker::observe::Monitor;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, atomic::Ordering};
use std::time::Duration;

/// A peer that shook hands this long ago is still connected: a session lives no longer.
const SESSION_MS: u64 = 180_000;
/// A user without connections is still there this long: many apps open one per request.
const LINGER: Duration = Duration::from_secs(60);

fn get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Object(members) = value else {
        return None;
    };
    members
        .iter()
        .find(|member| member.key == key)
        .map(|member| &member.value.value)
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    match get(value, key) {
        Some(Value::String(text)) => text,
        _ => "",
    }
}
fn number(value: &Value, key: &str) -> Option<u64> {
    match get(value, key) {
        Some(Value::Number(number)) => number.as_str().parse().ok(),
        _ => None,
    }
}
fn items(value: Option<&Value>) -> &[Node] {
    match value {
        Some(Value::Array(items)) => items,
        _ => &[],
    }
}
/// Under what a client is counted: its name, or the public key of a peer without one.
fn who(client: &Value) -> &str {
    match text(client, "name") {
        "" => text(client, "public_key"),
        name => name,
    }
}

/// Bytes up and down and the last handshake of each client of a device: peers of one name are one
/// client.
fn by_client(peers: &[Node]) -> HashMap<&str, ((u64, u64), Option<u64>)> {
    let mut clients: HashMap<&str, ((u64, u64), Option<u64>)> = HashMap::new();
    for peer in peers {
        let peer = &peer.value;
        let ((up, down), handshake) = clients.entry(who(peer)).or_default();
        // What the device received is what the client sent.
        *up += number(peer, "rx").unwrap_or(0);
        *down += number(peer, "tx").unwrap_or(0);
        *handshake = number(peer, "handshake_ms").max(*handshake);
    }
    clients
}

/// Counts what the peers of the endpoints moved, which a device built anew forgets, and gives the
/// last handshake each device has by endpoint and public key.
pub(crate) fn gather(
    monitor: &Monitor,
    options: &Config,
    instance: &Instance,
) -> HashMap<(String, String), u64> {
    let mut handshakes = HashMap::new();
    for (tag, _) in &options.endpoints {
        let Some(status) = instance
            .dial_table()
            .get(tag)
            .and_then(|outbound| outbound.status())
        else {
            continue;
        };
        let peers = items(get(&status, "peers"));
        for (who, (moved, handshake)) in by_client(peers) {
            monitor.usage.device(tag, who, moved, handshake);
        }
        for peer in peers {
            if let Some(at) = number(&peer.value, "handshake_ms") {
                let key = text(&peer.value, "public_key").to_string();
                handshakes.insert((tag.clone(), key), at);
            }
        }
    }
    handshakes
}

/// How long the prefix `network` is, if `address` is in it.
fn covers(network: &str, address: IpAddr) -> Option<u32> {
    let (base, bits) = network.split_once('/')?;
    let (base, bits): (IpAddr, u32) = (base.parse().ok()?, bits.parse().ok()?);
    let (base, address, width) = match (base, address) {
        (IpAddr::V4(base), IpAddr::V4(address)) => {
            (u32::from(base).into(), u32::from(address).into(), 32)
        }
        (IpAddr::V6(base), IpAddr::V6(address)) => (u128::from(base), u128::from(address), 128),
        _ => return None,
    };
    let differ = base ^ address;
    (differ.checked_shr(width - bits.min(width)).unwrap_or(0) == 0).then_some(bits)
}

/// The peer of `clients` whose addresses `address` is one of, as the device routes: by the
/// longest prefix.
fn peer_of(clients: &[Node], address: IpAddr) -> Option<usize> {
    let longest = |client: &Node| {
        items(get(&client.value, "addresses"))
            .iter()
            .filter_map(|network| match &network.value {
                Value::String(network) => covers(network, address),
                _ => None,
            })
            .max()
    };
    clients
        .iter()
        .enumerate()
        .filter_map(|(index, client)| Some((longest(client)?, index)))
        .max_by_key(|(bits, _)| *bits)
        .map(|(_, index)| index)
}

/// `roster`, the clients as the configuration has them, with what each does at `now_ms`.
pub(crate) fn live(
    roster: &Value,
    monitor: &Monitor,
    options: &Config,
    instance: &Instance,
    now_ms: u64,
) -> Value {
    let handshakes = gather(monitor, options, instance);
    let mut users: HashMap<(Arc<str>, Arc<str>), [u64; 3]> = HashMap::new();
    let mut sources: HashMap<(Arc<str>, IpAddr), u64> = HashMap::new();
    crate::api::tracker(instance).for_each(|connection| {
        let metadata = &connection.metadata;
        if connection.is_closing() {
            return;
        }
        let inbound = Arc::clone(&metadata.inbound);
        let Some(user) = metadata.user() else {
            let source = metadata.source.ip().to_canonical();
            *sources.entry((inbound, source)).or_default() += 1;
            return;
        };
        let [up, down, count] = users.entry((inbound, user.into())).or_default();
        if let Some(counters) = monitor.counters(metadata.id) {
            *up += counters.up.load(Ordering::Relaxed);
            *down += counters.down.load(Ordering::Relaxed);
        }
        *count += 1;
    });
    let mut roster = roster.clone();
    let Value::Array(entries) = &mut roster else {
        return roster;
    };
    for entry in entries {
        let tag: Arc<str> = text(&entry.value, "tag").into();
        let Value::Object(members) = &mut entry.value else {
            continue;
        };
        let Some(Value::Array(clients)) = members
            .iter_mut()
            .find(|member| member.key == "clients")
            .map(|member| &mut member.value.value)
        else {
            continue;
        };
        let mut open = vec![0; clients.len()];
        for ((inbound, source), count) in &sources {
            if *inbound == tag
                && let Some(index) = peer_of(clients, *source)
            {
                open[index] += count;
            }
        }
        for (client, open) in clients.iter_mut().zip(open) {
            let total = monitor.usage.get(&tag, who(&client.value));
            let enabled = get(&client.value, "enabled") != Some(&Value::Bool(false));
            let key = text(&client.value, "public_key");
            let ([up, down, connections], online, seen) = if key.is_empty() {
                let name = text(&client.value, "name").into();
                let [up, down, count] = users
                    .get(&(Arc::clone(&tag), name))
                    .copied()
                    .unwrap_or_default();
                let ended = total.ended.map(|at| at.elapsed());
                (
                    [total.up + up, total.down + down, count],
                    count > 0 || ended.is_some_and(|ago| ago < LINGER),
                    match count {
                        0 => ended.map(|ago| now_ms.saturating_sub(ago.as_millis() as u64)),
                        _ => Some(now_ms),
                    },
                )
            } else {
                let handshake = handshakes.get(&(tag.to_string(), key.to_string()));
                (
                    [total.up, total.down, open],
                    handshake.is_some_and(|at| now_ms.saturating_sub(*at) < SESSION_MS),
                    total.handshake_ms,
                )
            };
            let Value::Object(members) = &mut client.value else {
                continue;
            };
            let number = |number: u64| Value::Number(number.into());
            members.extend([
                Member::new("online", Value::Bool(enabled && online)),
                Member::new("seen_ms", seen.map_or(Value::Null, number)),
                Member::new("up", number(up)),
                Member::new("down", number(down)),
                Member::new("connections", number(connections)),
            ]);
        }
    }
    roster
}

/// The client `client` of `tag` in the answer of [`live`]: under what it is counted, and how many
/// connections it has.
pub(crate) fn find(live: &Value, tag: &str, client: &str) -> Option<(String, u64)> {
    items(Some(live))
        .iter()
        .filter(|entry| text(&entry.value, "tag") == tag)
        .flat_map(|entry| items(get(&entry.value, "clients")))
        .find(|found| [who(&found.value), text(&found.value, "public_key")].contains(&client))
        .map(|found| {
            let connections = number(&found.value, "connections").unwrap_or(0);
            (who(&found.value).to_string(), connections)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_of_one_name_are_one_client() {
        let peers = ours_json::parse(
            br#"[{"name": "a", "public_key": "k1", "rx": 1, "tx": 10, "handshake_ms": 7}, {"name": "a", "public_key": "k2", "rx": 2, "tx": 20, "handshake_ms": null}, {"name": "", "public_key": "k3", "rx": 4, "tx": 40, "handshake_ms": null}]"#,
        )
        .unwrap()
        .value;
        let clients = by_client(items(Some(&peers)));
        assert_eq!(clients["a"], ((3, 30), Some(7)));
        assert_eq!(clients["k3"], ((4, 40), None));
        assert_eq!(clients.len(), 2);
    }

    #[test]
    fn a_source_belongs_to_the_peer_with_the_longest_prefix() {
        let clients = ours_json::parse(
            br#"[{"addresses": ["10.0.0.0/8", "fd00::/8"]}, {"addresses": ["10.8.0.2/32"]}, {"addresses": []}]"#,
        )
        .unwrap()
        .value;
        for (source, peer) in [
            ("10.8.0.2", Some(1)),
            ("10.8.0.3", Some(0)),
            ("fd00::5", Some(0)),
            ("192.0.2.1", None),
            ("::1", None),
        ] {
            assert_eq!(
                peer_of(items(Some(&clients)), source.parse().unwrap()),
                peer,
                "{source}"
            );
        }
        assert_eq!(covers("0.0.0.0/0", "192.0.2.1".parse().unwrap()), Some(0));
        assert_eq!(covers("::/0", "2001:db8::1".parse().unwrap()), Some(0));
    }
}
