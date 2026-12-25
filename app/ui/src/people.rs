//! Whose traffic it is: the user an inbound authenticated, or who the configuration says an
//! address belongs to.
use crate::api::{get, visible};
use ours_api::config::Config;
use ours_json::Value;
use std::net::IpAddr;

#[derive(Default)]
pub(crate) struct People {
    /// The addresses of WireGuard peers: the endpoint, the network and the name.
    peers: Vec<(String, Network, String)>,
    /// The addresses `adblock.clients` names.
    clients: Vec<(Network, String)>,
}

impl People {
    pub(crate) fn of(options: &Config) -> People {
        let mut people = People::default();
        for (tag, blocks) in &options.endpoints {
            let blocks = blocks.canonical();
            let Some(peers) = get(&blocks, "wireguard").and_then(|block| get(block, "peers"))
            else {
                continue;
            };
            for peer in list(peers) {
                let Some(name) = string(get(peer, "name")).filter(|name| !name.is_empty()) else {
                    continue;
                };
                for network in get(peer, "allowed_ips").map(list).unwrap_or_default() {
                    if let Some(network) = string(Some(network)).and_then(Network::parse) {
                        people.peers.push((tag.clone(), network, visible(name)));
                    }
                }
            }
        }
        let adblock = options
            .sections
            .entries()
            .find(|(key, _)| *key == "adblock")
            .map(|(_, decoded)| &decoded.canonical);
        if let Some(Value::Object(clients)) = adblock.and_then(|block| get(block, "clients")) {
            for client in clients {
                let source =
                    get(&client.value.value, "match").and_then(|matched| get(matched, "source"));
                for network in source.map(list).unwrap_or_default() {
                    if let Some(network) = string(Some(network)).and_then(Network::parse) {
                        people.clients.push((network, visible(&client.key)));
                    }
                }
            }
        }
        people
    }

    /// Who traffic is counted for.
    pub(crate) fn client(&self, inbound: &str, user: Option<&str>, source: IpAddr) -> String {
        self.user(inbound, user, source).unwrap_or_else(|| {
            longest(
                self.clients.iter().map(|(network, name)| (network, name)),
                source,
            )
            .cloned()
            .unwrap_or_else(|| source.to_string())
        })
    }

    /// The user behind a connection: the authenticated one, or the WireGuard peer it came from.
    pub(crate) fn user(&self, inbound: &str, user: Option<&str>, source: IpAddr) -> Option<String> {
        if let Some(user) = user.filter(|user| !user.is_empty()) {
            return Some(visible(user));
        }
        let peers = self.peers.iter().filter(|(tag, ..)| tag == inbound);
        longest(peers.map(|(_, network, name)| (network, name)), source).cloned()
    }
}

/// The name of the narrowest network `address` is in, as a device routes.
fn longest<'a>(
    networks: impl Iterator<Item = (&'a Network, &'a String)>,
    address: IpAddr,
) -> Option<&'a String> {
    networks
        .filter(|(network, _)| network.contains(address.to_canonical()))
        .max_by_key(|(network, _)| network.bits)
        .map(|(_, name)| name)
}

/// The items of a list, or the one value written in its place.
fn list(value: &Value) -> Vec<&Value> {
    match value {
        Value::Array(items) => items.iter().map(|item| &item.value).collect(),
        one => vec![one],
    }
}

fn string(value: Option<&Value>) -> Option<&str> {
    match value {
        Some(Value::String(text)) => Some(text),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Network {
    address: IpAddr,
    bits: u32,
}

impl Network {
    /// `10.0.0.0/24`, or an address alone.
    fn parse(text: &str) -> Option<Network> {
        let (address, bits) = match text.split_once('/') {
            Some((address, bits)) => (address, Some(bits)),
            None => (text, None),
        };
        let address: IpAddr = address.parse().ok()?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            Some(bits) => bits.parse().ok().filter(|bits| *bits <= width)?,
            None => width,
        };
        Some(Network { address, bits })
    }

    fn contains(&self, address: IpAddr) -> bool {
        let (mine, other, width) = match (self.address, address) {
            (IpAddr::V4(mine), IpAddr::V4(other)) => {
                (u32::from(mine).into(), u32::from(other).into(), 32)
            }
            (IpAddr::V6(mine), IpAddr::V6(other)) => (u128::from(mine), u128::from(other), 128),
            _ => return false,
        };
        (mine ^ other).checked_shr(width - self.bits).unwrap_or(0) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::config::{Blocks, Decoded};

    fn decoded(json: &str) -> Decoded {
        Decoded {
            canonical: ours_json::parse(json.as_bytes()).unwrap().value,
            ..Decoded::new(ours_config::options::StubOptions::default())
        }
    }

    #[test]
    fn a_client_is_its_user_its_peer_its_name_or_its_address() {
        let mut config = Config::default();
        config.endpoints.push((
            "wg".into(),
            Blocks::of(
                "wireguard",
                decoded(
                    r#"{"peers": [
                        {"name": "phone", "allowed_ips": ["10.7.0.3/32", "fd00::3/128"]},
                        {"name": "office", "allowed_ips": "10.7.0.0/16"},
                        {"allowed_ips": ["10.7.0.9/32"]}]}"#,
                ),
            ),
        ));
        config.sections.insert(
            "adblock",
            decoded(
                r#"{"clients": {
                    "tv": {"match": {"source": "192.168.1.41"}},
                    "guests": {"match": {"source": ["192.168.2.0/24"]}},
                    "trusted": {"match": {"user": "alice"}}}}"#,
            ),
        );
        let people = People::of(&config);
        for (inbound, user, source, expected) in [
            ("wg", None, "10.7.0.3", "phone"),
            ("wg", None, "fd00::3", "phone"),
            ("wg", None, "10.7.0.4", "office"),
            ("wg", Some("alice"), "10.7.0.3", "alice"),
            ("in", None, "10.7.0.3", "10.7.0.3"),
            ("in", Some(""), "192.168.1.41", "tv"),
            ("in", None, "::ffff:192.168.2.7", "guests"),
            ("in", None, "192.168.3.7", "192.168.3.7"),
            ("in", Some("a\u{202e}b"), "192.168.1.41", "a\\u{202e}b"),
        ] {
            assert_eq!(
                people.client(inbound, user, source.parse().unwrap()),
                expected,
                "{inbound} {user:?} {source}"
            );
        }
        let address = "10.0.0.7".parse().unwrap();
        assert_eq!(
            people.user("in", None, address),
            None,
            "an address is no user"
        );
    }
}
