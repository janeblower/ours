//! What applying a configuration changes for people: whose key goes, and who may open the
//! dashboard, where.
use std::net::IpAddr;

use ours_api::Metadata;
use ours_api::config::{Blocks, Config};
use ours_json::Value;
use ours_kernel::graph::effective_tag;
use ours_tracker::Tracker;

use crate::Host;
use crate::api::{array, get, number, obj, string, text};
use crate::options::{AdminOptions, AdminUser};

/// The users of an inbound with one name, or a peer of a WireGuard endpoint.
struct Person {
    tag: String,
    name: String,
    kind: String,
    /// Each entry as decoded, to tell a changed one.
    entries: Vec<String>,
    connections: Connections,
}

/// How the connections of a person are told from others of the inbound.
enum Connections {
    User(String),
    /// Users without a name are not told from one another.
    Unnamed,
    From(Vec<String>),
}

impl Connections {
    fn include(&self, metadata: &Metadata) -> bool {
        match self {
            Connections::User(name) => metadata.user() == Some(name),
            Connections::Unnamed => metadata.user().unwrap_or_default().is_empty(),
            Connections::From(prefixes) => prefixes
                .iter()
                .any(|prefix| covers(prefix, metadata.source.ip())),
        }
    }
}

fn covers(prefix: &str, ip: IpAddr) -> bool {
    let (address, bits) = prefix.split_once('/').unwrap_or((prefix, "128"));
    let (Ok(address), Ok(bits)) = (address.parse::<IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    match (address, ip.to_canonical()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            (a.to_bits() ^ b.to_bits()).leading_zeros() >= bits.min(32)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            (a.to_bits() ^ b.to_bits()).leading_zeros() >= bits.min(128)
        }
        _ => false,
    }
}

/// Whether `client` of the inbound `tag` has no name and goes by its place in the list, where
/// another stands once the list changes.
pub(crate) fn goes_by_place(options: &Config, tag: &str, client: &str) -> bool {
    listed(options).iter().any(|person| {
        person.tag == tag
            && person.name == client
            && matches!(person.connections, Connections::Unnamed)
    })
}

fn listed(options: &Config) -> Vec<Person> {
    let mut people: Vec<Person> = Vec::new();
    let mut add = |(index, (name, blocks)): (usize, &(String, Blocks)), list: &str| {
        let Some(kind) = blocks.kind() else { return };
        let decoded = blocks.canonical();
        let Some(Value::Array(entries)) = get(&decoded, kind).and_then(|block| get(block, list))
        else {
            return;
        };
        let tag = effective_tag(name, index);
        for (position, entry) in entries.iter().enumerate() {
            let entry = &entry.value;
            let named = ["name", "username"]
                .into_iter()
                .find_map(|key| string(entry, key).ok().filter(|name| !name.is_empty()));
            let (name, connections) = if list == "peers" {
                let prefixes = match get(entry, "allowed_ips") {
                    Some(Value::Array(prefixes)) => {
                        prefixes.iter().map(|prefix| &prefix.value).collect()
                    }
                    Some(one) => vec![one],
                    None => Vec::new(),
                };
                let prefixes = prefixes.into_iter().filter_map(|prefix| match prefix {
                    Value::String(prefix) => Some(prefix.clone()),
                    _ => None,
                });
                let name = named.or(string(entry, "public_key").ok());
                (
                    name.unwrap_or_default().to_string(),
                    Connections::From(prefixes.collect()),
                )
            } else {
                match named {
                    Some(name) => (name.to_string(), Connections::User(name.to_string())),
                    None => (format!("user{}", position + 1), Connections::Unnamed),
                }
            };
            let entry = ours_json::to_string_pretty(entry);
            match people
                .iter_mut()
                .find(|person| person.tag == tag && person.name == name)
            {
                Some(person) => {
                    person.entries.push(entry);
                    if let (Connections::From(all), Connections::From(more)) =
                        (&mut person.connections, connections)
                    {
                        all.extend(more);
                    }
                }
                None => people.push(Person {
                    tag: tag.clone(),
                    name,
                    kind: kind.to_string(),
                    entries: vec![entry],
                    connections,
                }),
            }
        }
    };
    for inbound in options.inbounds.iter().enumerate() {
        add(inbound, "users");
    }
    for endpoint in options.endpoints.iter().enumerate() {
        add(endpoint, "peers");
    }
    people
}

/// Who gets access with `to`, who loses it, and whose key is gone or changed, with how many
/// connections they have now.
pub(crate) fn people(from: &Config, to: &Config, tracker: &Tracker) -> Value {
    let (before, after) = (listed(from), listed(to));
    let same = |a: &Person, b: &Person| a.tag == b.tag && a.name == b.name;
    let person = |person: &Person| {
        [
            ("tag", text(&person.tag)),
            ("name", text(&person.name)),
            ("type", text(&person.kind)),
        ]
    };
    let without = |list: &[Person], other: &[Person]| {
        array(
            list.iter()
                .filter(|a| !other.iter().any(|b| same(a, b)))
                .map(|a| obj(person(a))),
        )
    };
    let mut cut: Vec<(&Person, u64)> = before
        .iter()
        .filter(|a| {
            !after.iter().any(|b| {
                same(a, b)
                    && a.kind == b.kind
                    && a.entries.iter().all(|entry| b.entries.contains(entry))
            })
        })
        .map(|person| (person, 0))
        .collect();
    if !cut.is_empty() {
        tracker.for_each(|connection| {
            let metadata = &connection.metadata;
            for (person, sessions) in &mut cut {
                if *metadata.inbound == *person.tag && person.connections.include(metadata) {
                    *sessions += 1;
                }
            }
        });
    }
    obj([
        ("added", without(&after, &before)),
        ("removed", without(&before, &after)),
        (
            "cut",
            array(cut.into_iter().map(|(cut, sessions)| {
                let [tag, name, kind] = person(cut);
                obj([tag, name, kind, ("sessions", number(sessions))])
            })),
        ),
    ])
}

pub(crate) fn admin(options: &Config) -> AdminOptions {
    options
        .sections
        .get::<AdminOptions>("admin")
        .cloned()
        .unwrap_or_default()
}

/// Where the dashboard is and who signs in, before and after; null when neither changes.
pub(crate) fn sign_in(from: &Config, to: &Config, host: &dyn Host) -> Value {
    let (before, after) = (admin(from).users, admin(to).users);
    let (now, next) = (host.listening(), host.listen(to));
    if now == next && before == after {
        return Value::Null;
    }
    let side = |listen: String, users: &[AdminUser]| {
        let users = users.iter().map(|user| {
            let renewed = before.iter().any(|known| {
                known.username == user.username && known.password_hash != user.password_hash
            });
            obj([
                ("username", text(&user.username)),
                ("role", text(user.role.as_str())),
                ("renewed", Value::Bool(renewed)),
            ])
        });
        obj([("listen", text(listen)), ("users", array(users))])
    };
    obj([("from", side(now, &before)), ("to", side(next, &after))])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_of_one_name_are_one_person() {
        let mut block = ours_api::config::Decoded::new(AdminOptions::default());
        let peers = br#"{"peers": [{"name": "phone", "public_key": "a", "allowed_ips": ["10.77.0.3/32"]}, {"name": "phone", "public_key": "b", "allowed_ips": "10.77.0.4/32"}]}"#;
        block.canonical = ours_json::parse(peers).unwrap().value;
        let mut config = Config::default();
        config
            .endpoints
            .push(("wg".into(), Blocks::of("wireguard", block)));
        let people = listed(&config);
        assert_eq!(people.len(), 1);
        assert_eq!(people[0].entries.len(), 2);
        for (source, expected) in [
            ("10.77.0.3", true),
            ("10.77.0.4", true),
            ("10.77.0.5", false),
        ] {
            let metadata = Metadata::new(
                "wg".into(),
                "wireguard",
                ours_api::Network::Tcp,
                (source.parse::<IpAddr>().unwrap(), 1).into(),
                ours_api::Destination::Domain("example.org".into(), 443),
            );
            assert_eq!(
                people[0].connections.include(&metadata),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn a_peer_is_told_by_its_addresses() {
        for (prefix, ip, expected) in [
            ("10.77.0.3/32", "10.77.0.3", true),
            ("10.77.0.3/32", "10.77.0.4", false),
            ("10.77.0.0/24", "10.77.0.200", true),
            ("0.0.0.0/0", "198.51.100.1", true),
            ("0.0.0.0/0", "2001:db8::1", false),
            ("2001:db8::/32", "2001:db8:5::1", true),
            ("10.77.0.3", "10.77.0.3", true),
            ("10.77.0.0/24", "::ffff:10.77.0.9", true),
            ("", "10.0.0.1", false),
        ] {
            assert_eq!(
                covers(prefix, ip.parse().unwrap()),
                expected,
                "{prefix} {ip}"
            );
        }
    }
}
