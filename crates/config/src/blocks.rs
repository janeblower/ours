//! The `listener`, `dial` and `tcp` blocks and the protocol blocks of inbounds and outbounds as
//! their option types have them.

use ours_api::config::Decoded;
use ours_codec::{Decode, Encode, References, Result};
use ours_json::{Member, Node, Value};

use crate::{address, error, flat, members, refuse, split_address};

/// The members of an inbound's `listener` block.
pub const LISTENER: &[&str] = &[
    "interface",
    "fwmark",
    "reuse_addr",
    "netns",
    "tcp",
    "udp",
    "first_request",
];

/// sing-box's names of the members of the shared `tcp` block.
const TCP_FLAT: &[(&str, &str)] = &[
    ("tcp_fast_open", "`tcp.fast_open`"),
    ("tcp_multi_path", "`tcp.multi_path`"),
    ("tcp_congestion", "`tcp.congestion`"),
    ("tcp_keep_alive", "`tcp.keep_alive.idle`"),
    ("tcp_keep_alive_interval", "`tcp.keep_alive.interval`"),
    ("disable_tcp_keep_alive", "`tcp.keep_alive: false`"),
    ("keep_alive", "`tcp.keep_alive`"),
];

/// sing-box's names of the members of a `dial` block.
pub const DIAL_FLAT: &[(&str, &str)] = &[
    ("bind_interface", "`interface` here"),
    ("routing_mark", "`fwmark` here"),
    ("network_strategy", "`interfaces.strategy`"),
    ("network_type", "`interfaces.type`"),
    ("fallback_network_type", "`interfaces.fallback`"),
    ("inet4_bind_address", "`bind.inet4`"),
    ("inet6_bind_address", "`bind.inet6`"),
    ("bind_address_no_port", "`bind.no_port`"),
    ("udp_fragment", "`udp.fragment`"),
];

/// sing-box's names of the members of a `listener` block.
const LISTEN_FLAT: &[(&str, &str)] = &[
    ("bind_interface", "`interface` here"),
    ("routing_mark", "`fwmark` here"),
    ("udp_timeout", "`udp.timeout`"),
    ("udp_fragment", "`udp.fragment`"),
    ("handshake_timeout", "`first_request.timeout`"),
    ("max_handshakes", "`first_request.limit`"),
];

/// sing-box's names of the members of `route.dial`.
const ROUTE_FLAT: &[(&str, &str)] = &[
    ("default_interface", "`dial.interface`"),
    ("default_mark", "`dial.fwmark`"),
    ("default_fallback_delay", "`dial.fallback_delay`"),
    ("default_network_strategy", "`dial.interfaces.strategy`"),
    ("default_network_type", "`dial.interfaces.type`"),
    (
        "default_fallback_network_type",
        "`dial.interfaces.fallback`",
    ),
    ("default_tcp_congestion", "`dial.tcp.congestion`"),
];

/// The members of a `dial` block, an outbound's or a DNS upstream's.
pub fn dial_members(node: &Node) -> Result<Vec<Member>> {
    let members = members(node, "dial")?;
    flat(&members, DIAL_FLAT)?;
    flat(&members, TCP_FLAT)?;
    Ok(members)
}

/// Whether `key` is a member of an inbound's `listener` block, by its name or sing-box's.
pub fn in_listener(key: &str) -> bool {
    LISTENER.contains(&key)
        || LISTEN_FLAT
            .iter()
            .chain(TCP_FLAT)
            .any(|(name, _)| *name == key)
}

/// The members of an inbound's `listener` block.
pub fn listener_block(node: &Node) -> Result<Vec<Member>> {
    let members = members(node, "listener")?;
    flat(&members, LISTEN_FLAT)?;
    flat(&members, TCP_FLAT)?;
    if let Some(member) = members
        .iter()
        .find(|member| !LISTENER.contains(&member.key.as_str()))
    {
        return Err(error(
            member.key_span,
            ours_codec::suggest::unknown_field("listener", &member.key, LISTENER),
        ));
    }
    Ok(members)
}

/// The `route` section's members: sing-box's dial defaults are `route.dial`.
pub fn route_dial(members: &[Member]) -> Result<()> {
    flat(members, ROUTE_FLAT)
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

/// An inbound that lets in only its users needs them: without any it refuses every client, so
/// an empty list is taken only as written. One with `fallbacks` still serves those.
pub fn require_users(members: &[Member], node: &Node, what: &str) -> Result<()> {
    let listed = |key: &str, empty: bool| {
        members.iter().any(|member| {
            member.key == key
                && matches!(&member.value.value, Value::Array(items) if empty || !items.is_empty())
        })
    };
    if listed("users", true) || listed("fallbacks", false) {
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
/// apart, nothing of the `dial` block.
pub fn dialer_members(node: &Node, what: &str) -> Result<Vec<Member>> {
    use ours_codec::Fields;
    let mut members = members(node, what)?;
    split_address(&mut members, "server", "server_port", true)?;
    refuse(&members, SHARED_BLOCKS)?;
    let dial = crate::options::DialerOptions::field_table();
    for member in &members {
        if dial
            .names()
            .chain(DIAL_FLAT.iter().chain(TCP_FLAT).map(|(name, _)| *name))
            .any(|name| name == member.key)
        {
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
