//! The `listener`, `dial` and `tcp` blocks and the protocol blocks of inbounds and outbounds as
//! their option types have them.

use ours_api::config::Decoded;
use ours_codec::{Decode, Encode, References, Result};
use ours_json::{Member, Node, Value};

use crate::{
    DIAL_BIND, DIAL_UDP, INTERFACES, KEEP_ALIVE, LISTEN_FIRST_REQUEST, LISTEN_UDP, ROUTE_DIAL,
    ROUTE_INTERFACES, ROUTE_TCP, TCP, address, enable, error, members, refuse, rename,
    split_address, ungroup,
};

/// The members of an inbound's `listener` block, by their native names.
pub const LISTENER: &[&str] = &[
    "interface",
    "fwmark",
    "reuse_addr",
    "netns",
    "tcp",
    "udp",
    "first_request",
];

/// What a `listener` block becomes, by sing-box's names.
const LISTENER_OPTIONS: &[&str] = &[
    "bind_interface",
    "routing_mark",
    "reuse_addr",
    "netns",
    "tcp_fast_open",
    "tcp_multi_path",
    "tcp_congestion",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "udp_timeout",
    "udp_fragment",
    "handshake_timeout",
    "max_handshakes",
];

/// The members of a `dial` block, an outbound's or a DNS upstream's, as `DialerOptions` names
/// them: `interface` and `fwmark`, and the blocks `interfaces`, `bind`, `tcp` and `udp`.
pub fn dial_members(node: &Node) -> Result<Vec<Member>> {
    let mut members = members(node, "dial")?;
    rename(
        &mut members,
        &[("interface", "bind_interface"), ("fwmark", "routing_mark")],
    )?;
    ungroup(&mut members, "interfaces", INTERFACES, None)?;
    ungroup(&mut members, "bind", DIAL_BIND, None)?;
    tcp(&mut members)?;
    ungroup(&mut members, "udp", DIAL_UDP, None)?;
    Ok(members)
}

/// The members of an inbound's `listener` block as `ListenOptions` names them.
pub fn listener_block(node: &Node) -> Result<Vec<Member>> {
    let mut members = members(node, "listener")?;
    rename(&mut members, LISTEN_NAMES)?;
    tcp(&mut members)?;
    ungroup(&mut members, "udp", LISTEN_UDP, None)?;
    ungroup(&mut members, "first_request", LISTEN_FIRST_REQUEST, None)?;
    if let Some(member) = members
        .iter()
        .find(|member| !LISTENER_OPTIONS.contains(&member.key.as_str()))
    {
        return Err(error(
            member.key_span,
            ours_codec::suggest::unknown_field("listener", &member.key, LISTENER),
        ));
    }
    Ok(members)
}

/// The shared `tcp` block as sing-box's flat members.
pub fn tcp(members: &mut Vec<Member>) -> Result<()> {
    const FLAT: &[(&str, &str)] = &[
        ("tcp_fast_open", "tcp.fast_open"),
        ("tcp_multi_path", "tcp.multi_path"),
        ("tcp_congestion", "tcp.congestion"),
        ("tcp_keep_alive", "tcp.keep_alive.idle"),
        ("tcp_keep_alive_interval", "tcp.keep_alive.interval"),
        ("disable_tcp_keep_alive", "tcp.keep_alive: false"),
        ("keep_alive", "tcp.keep_alive"),
    ];
    if let Some((member, (_, instead))) = members
        .iter()
        .find_map(|member| Some((member, FLAT.iter().find(|(name, _)| *name == member.key)?)))
    {
        return Err(error(
            member.key_span,
            format!("`{}` is `{instead}`", member.key),
        ));
    }
    let Some(index) = members.iter().position(|member| member.key == "tcp") else {
        return Ok(());
    };
    let block = members.remove(index);
    let mut fields = self::members(&block.value, "tcp")?;
    keep_alive(&mut fields)?;
    for (offset, field) in fields.into_iter().enumerate() {
        let key = match TCP.iter().find(|(key, _)| *key == field.key) {
            Some((_, name)) => name.to_string(),
            None if [
                "disable_tcp_keep_alive",
                "tcp_keep_alive",
                "tcp_keep_alive_interval",
            ]
            .contains(&field.key.as_str()) =>
            {
                field.key.clone()
            }
            None => {
                return Err(error(
                    field.key_span,
                    ours_codec::suggest::unknown_field(
                        "tcp",
                        &field.key,
                        &["fast_open", "multi_path", "congestion", "keep_alive"],
                    ),
                ));
            }
        };
        members.insert(index + offset, Member { key, ..field });
    }
    Ok(())
}

/// `keep_alive` inside `tcp` as sing-box's three keep-alive members.
fn keep_alive(members: &mut Vec<Member>) -> Result<()> {
    if let Some(member) = members.iter_mut().find(|member| member.key == "keep_alive") {
        match member.value.value {
            Value::Bool(false) => {
                member.key = "disable_tcp_keep_alive".to_string();
                member.value.value = Value::Bool(true);
                return Ok(());
            }
            Value::Bool(true) => {
                return Err(error(
                    member.value.span,
                    "keep_alive: `false`, or the block `{idle, interval}`",
                ));
            }
            _ => {}
        }
    }
    ungroup(members, "keep_alive", KEEP_ALIVE, None)
}

/// `route.dial` as `RouteOptions` names its members: `default_interface`, `default_mark`,
/// `default_fallback_delay` and the `default_network_*` of `interfaces`.
pub fn route_dial(members: &mut Vec<Member>) -> Result<()> {
    const FLAT: &[(&str, &str)] = &[
        ("default_interface", "dial.interface"),
        ("default_mark", "dial.fwmark"),
        ("default_fallback_delay", "dial.fallback_delay"),
        ("default_network_strategy", "dial.interfaces.strategy"),
        ("default_network_type", "dial.interfaces.type"),
        ("default_fallback_network_type", "dial.interfaces.fallback"),
        ("default_tcp_congestion", "dial.tcp.congestion"),
    ];
    if let Some((member, (_, instead))) = members
        .iter()
        .find_map(|member| Some((member, FLAT.iter().find(|(name, _)| *name == member.key)?)))
    {
        return Err(error(
            member.key_span,
            format!("`{}` is `{instead}`", member.key),
        ));
    }
    let Some(index) = members.iter().position(|member| member.key == "dial") else {
        return Ok(());
    };
    let block = members.remove(index);
    let mut fields = self::members(&block.value, "dial")?;
    ungroup(&mut fields, "interfaces", ROUTE_INTERFACES, None)?;
    ungroup(&mut fields, "tcp", ROUTE_TCP, None)?;
    for (offset, field) in fields.into_iter().enumerate() {
        let key = match ROUTE_DIAL.iter().find(|(key, _)| *key == field.key) {
            Some((_, name)) => name.to_string(),
            None if ROUTE_INTERFACES
                .iter()
                .chain(ROUTE_TCP)
                .any(|(_, name)| *name == field.key) =>
            {
                field.key.clone()
            }
            None => {
                return Err(error(
                    field.key_span,
                    ours_codec::suggest::unknown_field(
                        "route.dial",
                        &field.key,
                        &["interface", "fwmark", "interfaces", "tcp", "fallback_delay"],
                    ),
                ));
            }
        };
        members.insert(index + offset, Member { key, ..field });
    }
    Ok(())
}

pub fn decode_members<T: Default + Decode + Encode + References + Send + Sync + 'static>(
    members: Vec<Member>,
    span: ours_json::Span,
) -> Result<Decoded> {
    Decoded::of::<T>(&Node {
        value: Value::Object(members),
        span,
    })
}

const LISTEN_NAMES: &[(&str, &str)] =
    &[("interface", "bind_interface"), ("fwmark", "routing_mark")];
/// Inbound fields of sing-box that rule actions replaced, and what to write instead.
const LISTEN_REMOVED: &[(&str, &str)] = &[
    ("sniff", "sniffing is the `sniff` rule action"),
    (
        "sniff_override_destination",
        "sniffing is the `sniff` rule action",
    ),
    ("sniff_timeout", "sniffing is the `sniff` rule action"),
    ("domain_strategy", "resolving is the `resolve` rule action"),
    (
        "udp_disable_domain_unmapping",
        "it is an option of a rule's route",
    ),
    ("proxy_protocol", "the PROXY protocol is not supported"),
    (
        "proxy_protocol_accept_no_header",
        "the PROXY protocol is not supported",
    ),
];
const SHARED_BLOCKS: &[(&str, &str)] = &[("multiplex", "mux")];

/// The members of an inbound's protocol block as its option type has them: `listen: host:port`
/// apart. The socket options are the loader's to add, from the entity's `listener` block.
pub fn listener_members(node: &Node, what: &str) -> Result<Vec<Member>> {
    let mut members = members(node, what)?;
    required_address(&members, node, "listen", "listen_port", what)?;
    split_address(&mut members, "listen", "listen_port", false)?;
    refuse(&members, SHARED_BLOCKS)?;
    if let Some((member, instead)) = members.iter().find_map(|member| {
        LISTEN_REMOVED
            .iter()
            .find(|(key, _)| member.key == *key)
            .map(|(_, instead)| (member, instead))
    }) {
        return Err(error(
            member.key_span,
            format!("`{}` is not an inbound field: {instead}", member.key),
        ));
    }
    Ok(members)
}

/// `key: host:port` with its port. Without the address an inbound would listen on every
/// interface and an outbound connect nowhere; without the port, on one the kernel picks.
fn required_address(
    members: &[Member],
    node: &Node,
    key: &str,
    port_key: &str,
    what: &str,
) -> Result<()> {
    let Some(member) = members.iter().find(|member| member.key == key) else {
        if let Some(port) = members.iter().find(|member| member.key == port_key) {
            return Err(error(
                port.key_span,
                format!("`{port_key}` belongs in `{key}: host:port`"),
            ));
        }
        // A misspelt `Server` is better told as the unknown field it is.
        if members
            .iter()
            .any(|member| member.key.eq_ignore_ascii_case(key))
        {
            return Ok(());
        }
        let example = if key == "listen" {
            "`listen: 127.0.0.1:1080`, `listen: :1080` for every address"
        } else {
            "`server: example.com:443`"
        };
        return Err(error(
            node.span,
            format!("{what}: `{key}` is required, as {example}"),
        ));
    };
    let (host, port) = address(&member.value, key)?;
    if host.is_empty() && port.is_none() {
        return Err(error(
            member.value.span,
            format!("{what}: `{key}` is empty: write it as `host:port`"),
        ));
    }
    if key == "listen" && !host.is_empty() && ours_codec::types::IpAddr::parse(&host).is_err() {
        return Err(error(
            member.value.span,
            format!(
                "listen: `{host}` is not an IP address: `listen` takes one, as `127.0.0.1:1080`, or `:1080` for every address"
            ),
        ));
    }
    if port.is_none() {
        let address = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let hint = if key == "listen" {
            format!("`{address}:1080`; `{address}:0` takes a port the system picks")
        } else {
            format!("`{address}:443`")
        };
        return Err(error(
            member.value.span,
            format!("{key}: `{host}` has no port: write it as {hint}"),
        ));
    }
    Ok(())
}

/// An inbound that lets in only its users needs some: without them it refuses every client.
/// One with `fallbacks` still serves those.
pub fn require_users(members: &[Member], node: &Node, what: &str) -> Result<()> {
    let listed = |key: &str| {
        members.iter().any(|member| {
            member.key == key
                && matches!(&member.value.value, Value::Array(items) if !items.is_empty())
        })
    };
    if listed("users") || listed("fallbacks") {
        return Ok(());
    }
    Err(error(
        node.span,
        format!("{what}: `users` is required: without users every client is refused"),
    ))
}

/// Decodes an inbound's protocol block into its option type `T`.
pub fn listener<T: Default + Decode + Encode + References + Send + Sync + 'static>(
    node: &Node,
) -> Result<Decoded> {
    decode_members::<T>(listener_members(node, "inbound")?, node.span)
}

/// Decodes an inbound's protocol block whose `users` the running inbound takes without being
/// rebuilt (`Inbound::hot_changed`): they are left out of the cold form a reload compares.
pub fn listener_with_users<T: Default + Decode + Encode + References + Send + Sync + 'static>(
    node: &Node,
) -> Result<Decoded> {
    Ok(hot_users(listener::<T>(node)?))
}

/// The same for an inbound that serves HTTP, whose users are one per `username`: of two users
/// of one name the later takes the name over, and the earlier's password lets no one in.
pub fn listener_with_unique_users<
    T: Default + Decode + Encode + References + Send + Sync + 'static,
>(
    node: &Node,
) -> Result<Decoded> {
    if let Value::Object(members) = &node.value
        && let Some(Value::Array(users)) = members
            .iter()
            .find(|member| member.key == "users")
            .map(|member| &member.value.value)
    {
        let mut seen: Vec<&str> = Vec::new();
        for user in users {
            let Value::Object(fields) = &user.value else {
                continue;
            };
            let Some(Member {
                value:
                    Node {
                        value: Value::String(name),
                        span,
                    },
                ..
            }) = fields.iter().find(|field| field.key == "username")
            else {
                continue;
            };
            if seen.contains(&name.as_str()) {
                return Err(error(
                    *span,
                    format!("users: `{name}` is listed twice: HTTP takes one password per name"),
                ));
            }
            seen.push(name);
        }
    }
    listener_with_users::<T>(node)
}

/// The inbound's `users` left out of the cold form a reload compares: the running inbound takes
/// them without being rebuilt.
pub fn hot_users(mut decoded: Decoded) -> Decoded {
    let mut cold = decoded.canonical.clone();
    if let Value::Object(members) = &mut cold {
        members.retain(|member| member.key != "users");
    }
    decoded.cold = Some(cold);
    decoded
}

/// The members of an outbound's protocol block as its option type has them: `server: host:port`
/// apart, `udp_over_tcp` on by its presence, nothing of the `dial` block.
pub fn dialer_members(node: &Node, what: &str) -> Result<Vec<Member>> {
    use ours_codec::Fields;
    let mut members = members(node, what)?;
    split_address(&mut members, "server", "server_port", true)?;
    enable(&mut members, "udp_over_tcp")?;
    refuse(&members, SHARED_BLOCKS)?;
    let dial = crate::options::DialerOptions::field_table();
    for member in &members {
        if dial.names().any(|name| name == member.key) {
            return Err(error(
                member.key_span,
                format!("`{}` belongs in the `dial` block", member.key),
            ));
        }
    }
    Ok(members)
}

thread_local! {
    static DETOURED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `decode` for an outbound whose `dial.detour` is set or not. The protocol block is decoded
/// without its `dial` block, so the loader tells it this way.
pub fn with_detour<R>(detoured: bool, decode: impl FnOnce() -> R) -> R {
    let previous = DETOURED.with(|cell| cell.replace(detoured));
    let result = decode();
    DETOURED.with(|cell| cell.set(previous));
    result
}

/// The members of an outbound's protocol block that names its server: `server: host:port` is
/// required, its port too unless the outbound hops over ports instead. Through a `dial.detour`
/// the server may be left out: the outbound it goes through, as `shadowtls`, makes the connection.
pub fn server_members(node: &Node, what: &str) -> Result<Vec<Member>> {
    let members = members(node, what)?;
    let named = members
        .iter()
        .any(|member| member.key == "server" || member.key == "server_port");
    if !named && DETOURED.with(std::cell::Cell::get) {
        return dialer_members(node, what);
    }
    if !members.iter().any(|member| member.key == "hop") {
        required_address(&members, node, "server", "server_port", what)?;
    } else if !members.iter().any(|member| member.key == "server") {
        return Err(error(node.span, format!("{what}: `server` is required")));
    }
    dialer_members(node, what)
}

/// Decodes an outbound's protocol block into its option type `T`.
pub fn dialer<
    T: Default + Decode + Encode + References + ours_codec::Fields + Send + Sync + 'static,
>(
    node: &Node,
) -> Result<Decoded> {
    let members = match T::field_table().names().any(|name| name == "server") {
        true => server_members(node, "outbound")?,
        false => dialer_members(node, "outbound")?,
    };
    decode_members::<T>(members, node.span)
}
