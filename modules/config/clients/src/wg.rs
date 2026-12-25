//! WireGuard clients: the next free tunnel address, and the client's configuration in each
//! format a client takes.

use std::net::IpAddr;

use ours_json::{Member, Node, Value};
use ours_mod_wireguard::conf;
use ours_mod_wireguard::options::{AwgOptions, WireGuardEndpointOptions, WireGuardPeer};
use ours_net_info::wan::{self, Wan};
use ours_wire::addr::text;

/// What a client is given about the endpoint.
#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub public_key: String,
    /// `host:port`, IPv6 in brackets.
    pub endpoint: String,
    pub mtu: u32,
    pub awg: Option<AwgOptions>,
    pub ciphers: Vec<String>,
    /// The resolvers a client is told to use.
    pub dns: Vec<String>,
}

/// One client: its keys and tunnel addresses. The private key is known only when it was made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    pub name: String,
    pub private_key: Option<String>,
    pub public_key: String,
    pub pre_shared_key: String,
    /// `10.8.0.2/32`, `fd00::2/128`.
    pub addresses: Vec<String>,
}

/// What stands for the private key of a client that has it: it was shown once, when made.
const UNKNOWN_KEY: &str = "<PRIVATE_KEY>";
const KEEPALIVE: u32 = 25;
/// The endpoint's MTU when it sets none, as `ours-mod-wireguard` takes it.
const DEFAULT_MTU: u32 = 1408;

fn bits_of(address: IpAddr) -> u32 {
    if address.is_ipv4() { 32 } else { 128 }
}

fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => u32::from(v4).into(),
        IpAddr::V6(v6) => v6.into(),
    }
}

fn address(v6: bool, number: u128) -> IpAddr {
    if v6 {
        IpAddr::V6(number.into())
    } else {
        IpAddr::V4((number as u32).into())
    }
}

fn within(candidate: IpAddr, (network, bits): (IpAddr, u8)) -> bool {
    if candidate.is_ipv4() != network.is_ipv4() {
        return false;
    }
    let shift = bits_of(candidate) - u32::from(bits);
    shift >= 128 || number(candidate) >> shift == number(network) >> shift
}

/// The lowest free host address of each of the endpoint's subnets, as `/32` or `/128`: not the
/// network or broadcast address, not the endpoint's own, not within a peer's allowed IPs no
/// wider than the subnet (a peer that routes `0.0.0.0/0` takes no tunnel address).
pub fn allocate(own: &[(IpAddr, u8)], peers: &[(IpAddr, u8)]) -> Result<Vec<String>, String> {
    let mut allocated = Vec::new();
    let mut seen_families = Vec::new();
    for &(server, bits) in own {
        let v6 = server.is_ipv6();
        let width = bits_of(server);
        if seen_families.contains(&v6) || u32::from(bits) >= width - 1 {
            continue;
        }
        let host_bits = width - u32::from(bits);
        let network = number(server)
            .checked_shr(host_bits)
            .unwrap_or(0)
            .checked_shl(host_bits)
            .unwrap_or(0);
        let size = if host_bits >= 128 {
            u128::MAX
        } else {
            1u128 << host_bits
        };
        // The search is bounded: a /64 has more addresses than clients a router serves.
        let last = network + (size - 1).min(1 << 20);
        let taken: Vec<(IpAddr, u8)> = peers
            .iter()
            .copied()
            .filter(|peer| peer.0.is_ipv6() == v6 && peer.1 >= bits)
            .collect();
        let free = (network + 1..last)
            .map(|candidate| address(v6, candidate))
            .find(|candidate| {
                *candidate != server
                    && !own.iter().any(|(own, _)| own == candidate)
                    && !taken.iter().any(|peer| within(*candidate, *peer))
            });
        match free {
            Some(candidate) => {
                allocated.push(format!("{candidate}/{width}"));
                seen_families.push(v6);
            }
            None => {
                return Err(format!(
                    "address {server}/{bits}: no free address left for a client"
                ));
            }
        }
    }
    if allocated.is_empty() {
        return Err("address: the endpoint's addresses leave no subnet for clients (give one a prefix, as 10.8.0.1/24)".into());
    }
    Ok(allocated)
}

/// The endpoint clients are given: `host` with the endpoint's port, or its `public_endpoint`.
pub fn reached_at(
    options: &WireGuardEndpointOptions,
    host: Option<&str>,
    wans: &[Wan],
) -> Result<String, String> {
    let Some(host) = host else {
        return public_endpoint(options, wans);
    };
    let mut named = options.clone();
    if matches!(named.public_endpoint.trim(), "" | "auto") {
        named.public_endpoint = host.to_string();
    }
    let endpoint = public_endpoint(&named, wans)?;
    let port = endpoint
        .rsplit_once(':')
        .and_then(|(_, port)| text::port(port));
    join(host.to_string(), port.unwrap_or_default())
}

/// The host of `host:port`, IPv6 without its brackets.
pub fn host_of(endpoint: &str) -> &str {
    endpoint
        .rsplit_once(':')
        .map_or(endpoint, |(host, _)| host)
        .trim_matches(['[', ']'])
}

/// What `public_endpoint` says, or for `auto` the WAN's address: a public one before a private
/// one, IPv4 before IPv6.
pub fn public_endpoint(options: &WireGuardEndpointOptions, wans: &[Wan]) -> Result<String, String> {
    let given = options.public_endpoint.trim();
    let port = options.listen_port;
    if !given.is_empty() && given != "auto" {
        if given.parse::<std::net::SocketAddr>().is_ok() {
            return Ok(given.to_string());
        }
        if let Ok(address) = given.parse::<IpAddr>() {
            return join(address.to_string(), port);
        }
        if let Some((host, port)) = given.rsplit_once(':')
            && !host.contains(':')
        {
            return match text::port(port) {
                Some(_) => Ok(format!("{host}:{port}")),
                None => Err(format!("public_endpoint {given:?}: invalid port {port:?}")),
            };
        }
        return join(given.to_string(), port);
    }
    let addresses = wans.iter().flat_map(|wan| wan.addresses.iter().copied());
    let mut candidates: Vec<IpAddr> = addresses.collect();
    candidates.sort_by_key(|address| (wan::is_private(*address), address.is_ipv6()));
    let address = candidates
        .first()
        .ok_or("public_endpoint: auto, and the host has no WAN address; set it to host:port")?;
    join(address.to_string(), port)
}

fn join(host: String, port: u16) -> Result<String, String> {
    if port == 0 {
        return Err("public_endpoint: without listen_port the port is the system's choice; set listen_port or a port in public_endpoint".into());
    }
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    Ok(format!("{host}:{port}"))
}

pub fn server(options: &WireGuardEndpointOptions, endpoint: String) -> Result<Server, String> {
    let private = ours_wireguard::keys::decode(&options.private_key)
        .map_err(|error| format!("private_key: {error}"))?;
    Ok(Server {
        public_key: ours_wireguard::keys::encode(&ours_wireguard::keys::public(&private)),
        endpoint,
        mtu: if options.mtu == 0 {
            DEFAULT_MTU
        } else {
            options.mtu
        },
        awg: options
            .awg
            .clone()
            .filter(|awg| *awg != AwgOptions::default()),
        ciphers: options.ciphers.0.clone(),
        dns: options.dns.0.iter().map(ToString::to_string).collect(),
    })
}

/// A new client with fresh keys and the next free addresses, and the peer the endpoint gets.
pub fn new_client(
    name: &str,
    options: &WireGuardEndpointOptions,
) -> Result<(Client, WireGuardPeer), String> {
    if options
        .peers
        .iter()
        .any(|peer| !name.is_empty() && peer.name == name)
    {
        return Err(format!("a client named `{name}` exists"));
    }
    let own: Vec<(IpAddr, u8)> = options
        .address
        .0
        .iter()
        .filter_map(|prefix| Some((prefix.0.addr.to_std()?, prefix.0.bits)))
        .collect();
    let peers: Vec<(IpAddr, u8)> = options
        .peers
        .iter()
        .flat_map(|peer| peer.allowed_ips.0.iter())
        .filter_map(|prefix| Some((prefix.0.addr.to_std()?, prefix.0.bits)))
        .collect();
    let addresses = allocate(&own, &peers)?;
    let private = ours_wireguard::keys::generate();
    let encode = ours_wireguard::keys::encode;
    let client = Client {
        name: name.to_string(),
        private_key: Some(encode(&private)),
        public_key: encode(&ours_wireguard::keys::public(&private)),
        pre_shared_key: encode(&ours_wireguard::keys::random()),
        addresses,
    };
    let value = Value::Object(vec![
        Member::new("name", Value::String(client.name.clone())),
        Member::new("public_key", Value::String(client.public_key.clone())),
        Member::new(
            "pre_shared_key",
            Value::String(client.pre_shared_key.clone()),
        ),
        Member::new(
            "allowed_ips",
            Value::Array(
                client
                    .addresses
                    .iter()
                    .map(|address| Node::new(Value::String(address.clone())))
                    .collect(),
            ),
        ),
    ]);
    let peer = ours_codec::decode_new(&Node::new(value), &mut ours_codec::Cx::new())
        .map_err(|error| error.to_string())?;
    Ok((client, peer))
}

/// The client of `peer` with fresh keys, and the peer that lets it in: the old key is let in no
/// more.
pub fn with_new_keys(peer: &WireGuardPeer) -> (Client, WireGuardPeer) {
    let private = ours_wireguard::keys::generate();
    let encode = ours_wireguard::keys::encode;
    let mut peer = peer.clone();
    peer.public_key = encode(&ours_wireguard::keys::public(&private));
    if !peer.pre_shared_key.is_empty() {
        peer.pre_shared_key = encode(&ours_wireguard::keys::random());
    }
    let client = Client {
        private_key: Some(encode(&private)),
        ..client_of(&peer)
    };
    (client, peer)
}

/// The client of a peer the endpoint has.
pub fn client_of(peer: &WireGuardPeer) -> Client {
    Client {
        name: peer.name.clone(),
        private_key: None,
        public_key: peer.public_key.clone(),
        pre_shared_key: peer.pre_shared_key.clone(),
        addresses: peer
            .allowed_ips
            .0
            .iter()
            .map(|prefix| prefix.0.to_string())
            .collect(),
    }
}

/// Where the client sends everything: the families it has an address of.
fn routes(client: &Client) -> Vec<&'static str> {
    let mut routes = Vec::new();
    if client
        .addresses
        .iter()
        .any(|address| !address.contains(':'))
    {
        routes.push("0.0.0.0/0");
    }
    if client.addresses.iter().any(|address| address.contains(':')) {
        routes.push("::/0");
    }
    routes
}

/// Plain WireGuard reaches the endpoint only with ChaCha20-Poly1305 among its ciphers.
fn plain_compatible(server: &Server, format: &str) -> Result<(), String> {
    if server.awg.is_some() {
        return Err(format!(
            "{format}: the endpoint uses AmneziaWG, which {format} does not speak; export `awg`"
        ));
    }
    if !server.ciphers.is_empty()
        && !server
            .ciphers
            .iter()
            .any(|cipher| cipher.trim() == "chacha20-poly1305")
    {
        return Err(format!(
            "{format}: the endpoint's ciphers leave out chacha20-poly1305, the only one plain WireGuard has"
        ));
    }
    Ok(())
}

/// AmneziaWG keys of ours that `awg setconf` refuses, so a client file carries them only as a comment.
const AWG_TOOLS_REJECT: [&str; 2] = ["RandomTrailers", "DisableCookies"];

/// A `.conf` as `wg-quick` (`awg` false) or `awg-quick` (`awg` true) reads it.
pub fn conf(server: &Server, client: &Client, awg: bool) -> Result<String, String> {
    if !awg {
        plain_compatible(server, "wg")?;
    }
    let mut text = String::from("[Interface]\n");
    if !client.name.is_empty() {
        text.push_str(&format!("# Name = {}\n", client.name));
    }
    text.push_str(&format!(
        "PrivateKey = {}\n",
        client.private_key.as_deref().unwrap_or(UNKNOWN_KEY)
    ));
    text.push_str(&format!("Address = {}\n", client.addresses.join(", ")));
    if !server.dns.is_empty() {
        text.push_str(&format!("DNS = {}\n", server.dns.join(", ")));
    }
    text.push_str(&format!("MTU = {}\n", server.mtu));
    if awg {
        let mut unsupported = Vec::new();
        for (key, value) in server.awg.as_ref().map(conf::awg_lines).unwrap_or_default() {
            if AWG_TOOLS_REJECT.contains(&key) {
                unsupported.push(format!("{key} = {value}"));
            } else {
                text.push_str(&format!("{key} = {value}\n"));
            }
        }
        if !unsupported.is_empty() {
            text.push_str(&format!("# The server also sets {}; awg-tools rejects these keys, add them only for a client that reads them\n", unsupported.join(", ")));
        }
        if !server.ciphers.is_empty() {
            text.push_str(&format!("Ciphers = {}\n", server.ciphers.join(",")));
        }
    }
    text.push_str("\n[Peer]\n");
    text.push_str(&format!("PublicKey = {}\n", server.public_key));
    if !client.pre_shared_key.is_empty() {
        text.push_str(&format!("PresharedKey = {}\n", client.pre_shared_key));
    }
    text.push_str(&format!("AllowedIPs = {}\n", routes(client).join(", ")));
    text.push_str(&format!("Endpoint = {}\n", server.endpoint));
    text.push_str(&format!("PersistentKeepalive = {KEEPALIVE}\n"));
    Ok(text)
}

fn strings<'a>(items: impl IntoIterator<Item = &'a str>) -> Value {
    Value::Array(
        items
            .into_iter()
            .map(|item| Node::new(Value::String(item.to_string())))
            .collect(),
    )
}

fn object(members: Vec<(&str, Value)>) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(key, value)| Member::new(key, value))
            .collect(),
    )
}

/// The host and port of the endpoint `public_endpoint` wrote, 51820 when it names no port.
fn endpoint_address(endpoint: &str) -> Result<(String, u16), String> {
    let (host, port) =
        text::split(endpoint).map_err(|error| format!("public_endpoint {endpoint:?}: {error}"))?;
    let port = match port {
        Some(port) => text::port(port)
            .ok_or_else(|| format!("public_endpoint {endpoint:?}: invalid port {port:?}"))?,
        None => 51820,
    };
    Ok((host.to_string(), port))
}

fn tag(client: &Client) -> String {
    if client.name.is_empty() {
        "wireguard".to_string()
    } else {
        format!("wg-{}", client.name)
    }
}

/// A sing-box 1.11+ `endpoints` item.
pub fn sing_box(server: &Server, client: &Client) -> Result<Value, String> {
    plain_compatible(server, "sing-box")?;
    let (host, port) = endpoint_address(&server.endpoint)?;
    let mut peer = vec![
        ("address", Value::String(host)),
        ("port", Value::Number(u64::from(port).into())),
        ("public_key", Value::String(server.public_key.clone())),
    ];
    if !client.pre_shared_key.is_empty() {
        peer.push((
            "pre_shared_key",
            Value::String(client.pre_shared_key.clone()),
        ));
    }
    peer.push(("allowed_ips", strings(routes(client))));
    peer.push((
        "persistent_keepalive_interval",
        Value::Number(u64::from(KEEPALIVE).into()),
    ));
    Ok(object(vec![
        ("type", Value::String("wireguard".into())),
        ("tag", Value::String(tag(client))),
        (
            "address",
            strings(client.addresses.iter().map(String::as_str)),
        ),
        (
            "private_key",
            Value::String(
                client
                    .private_key
                    .clone()
                    .unwrap_or_else(|| UNKNOWN_KEY.into()),
            ),
        ),
        ("mtu", Value::Number(u64::from(server.mtu).into())),
        ("peers", Value::Array(vec![Node::new(object(peer))])),
    ]))
}

/// An Xray `outbounds` item.
pub fn xray(server: &Server, client: &Client) -> Result<Value, String> {
    plain_compatible(server, "Xray")?;
    let mut peer = vec![("publicKey", Value::String(server.public_key.clone()))];
    if !client.pre_shared_key.is_empty() {
        peer.push(("preSharedKey", Value::String(client.pre_shared_key.clone())));
    }
    peer.push(("endpoint", Value::String(server.endpoint.clone())));
    peer.push(("allowedIPs", strings(routes(client))));
    peer.push(("keepAlive", Value::Number(u64::from(KEEPALIVE).into())));
    Ok(object(vec![
        ("protocol", Value::String("wireguard".into())),
        ("tag", Value::String(tag(client))),
        (
            "settings",
            object(vec![
                (
                    "secretKey",
                    Value::String(
                        client
                            .private_key
                            .clone()
                            .unwrap_or_else(|| UNKNOWN_KEY.into()),
                    ),
                ),
                (
                    "address",
                    strings(client.addresses.iter().map(String::as_str)),
                ),
                ("peers", Value::Array(vec![Node::new(object(peer))])),
                ("mtu", Value::Number(u64::from(server.mtu).into())),
            ]),
        ),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(dead_code, reason = "only the text vectors are read here")]
    mod harness {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../libs/wire/tests/vectors/harness.rs"
        ));
    }

    #[test]
    fn text_addresses_are_pinned() {
        harness::check_text(
            "text-wireguard-client.txt",
            &|input| match harness::words(input).as_slice() {
                ["parse", text] => match endpoint_address(text) {
                    Ok((host, port)) => format!("{host:?} {port}"),
                    Err(error) => format!("error {error}"),
                },
                _ => panic!("unknown vector: {input}"),
            },
        );
    }

    fn prefix(text: &str) -> (IpAddr, u8) {
        let (address, bits) = text.split_once('/').unwrap();
        (address.parse().unwrap(), bits.parse().unwrap())
    }

    #[test]
    fn the_next_free_address_of_each_family_is_taken() {
        let own = [prefix("10.8.0.1/24"), prefix("fd00::1/64")];
        assert_eq!(allocate(&own, &[]).unwrap(), ["10.8.0.2/32", "fd00::2/128"]);
        let peers = [
            prefix("10.8.0.2/32"),
            prefix("10.8.0.4/31"),
            prefix("fd00::2/128"),
            prefix("0.0.0.0/0"),
            prefix("192.168.1.0/24"),
        ];
        assert_eq!(
            allocate(&own, &peers).unwrap(),
            ["10.8.0.3/32", "fd00::3/128"]
        );
        // The server need not be the first address.
        assert_eq!(
            allocate(&[prefix("10.8.0.2/30")], &[]).unwrap(),
            ["10.8.0.1/32"]
        );
        let full = [prefix("10.8.0.1/32"), prefix("10.8.0.2/32")];
        assert_eq!(
            allocate(&[prefix("10.8.0.1/30")], &full).unwrap_err(),
            "address 10.8.0.1/30: no free address left for a client"
        );
        assert!(allocate(&[prefix("10.8.0.1/32")], &[]).is_err());
    }

    fn wan(addresses: &[&str]) -> Wan {
        Wan {
            v6: false,
            index: 2,
            name: "eth0".into(),
            addresses: addresses
                .iter()
                .map(|address| address.parse().unwrap())
                .collect(),
        }
    }

    #[test]
    fn the_public_endpoint_is_given_or_the_wan_s() {
        let options = |public: &str, port| WireGuardEndpointOptions {
            public_endpoint: public.into(),
            listen_port: port,
            ..WireGuardEndpointOptions::default()
        };
        assert_eq!(
            public_endpoint(&options("vpn.example.com:443", 51820), &[]).unwrap(),
            "vpn.example.com:443"
        );
        assert_eq!(
            public_endpoint(&options("vpn.example.com", 51820), &[]).unwrap(),
            "vpn.example.com:51820"
        );
        assert_eq!(
            public_endpoint(&options("2001:db8::1", 51820), &[]).unwrap(),
            "[2001:db8::1]:51820"
        );
        assert_eq!(
            public_endpoint(&options("[2001:db8::1]:5", 51820), &[]).unwrap(),
            "[2001:db8::1]:5"
        );
        let wans = [wan(&["100.64.3.4"]), wan(&["203.0.113.9"])];
        assert_eq!(
            public_endpoint(&options("auto", 51820), &wans).unwrap(),
            "203.0.113.9:51820"
        );
        assert_eq!(
            public_endpoint(&options("", 51820), &wans[..1]).unwrap(),
            "100.64.3.4:51820"
        );
        assert!(public_endpoint(&options("", 0), &wans).is_err());
        assert!(public_endpoint(&options("", 51820), &[]).is_err());
    }

    #[test]
    fn a_given_host_takes_the_place_of_the_configured_one() {
        for (public, host, expected) in [
            ("auto", "vpn.example.com", "vpn.example.com:51820"),
            ("old.example.com:443", "2001:db8::1", "[2001:db8::1]:443"),
            ("203.0.113.9", "198.51.100.1", "198.51.100.1:51820"),
        ] {
            let options = WireGuardEndpointOptions {
                public_endpoint: public.into(),
                listen_port: 51820,
                ..WireGuardEndpointOptions::default()
            };
            let endpoint = reached_at(&options, Some(host), &[]).unwrap();
            assert_eq!(endpoint, expected);
            assert_eq!(host_of(&endpoint), host);
        }
    }

    #[test]
    fn a_port_is_digits_only() {
        let options = WireGuardEndpointOptions {
            public_endpoint: "vpn.example.com:+80".into(),
            listen_port: 51820,
            ..WireGuardEndpointOptions::default()
        };
        assert_eq!(
            public_endpoint(&options, &[]).unwrap_err(),
            "public_endpoint \"vpn.example.com:+80\": invalid port \"+80\""
        );
    }

    #[test]
    fn a_bracketed_address_without_a_port_is_bracketed_once() {
        let options = WireGuardEndpointOptions {
            public_endpoint: "[2001:db8::1]".into(),
            listen_port: 51820,
            ..WireGuardEndpointOptions::default()
        };
        assert_eq!(
            public_endpoint(&options, &[]).unwrap(),
            "[2001:db8::1]:51820"
        );
    }
}
