//! AnyTLS (sing-box `protocol/anytls` over `sing-anytls` 0.0.11): TLS, the SHA-256 of a password
//! and padding, then a session of framed streams. Each stream starts with its destination; UDP
//! is UDP-over-TCP v2 inside a stream.
//!
//! The client keeps sessions whose stream has ended and gives the next connection the newest of
//! them, so a session carries one stream at a time; the server takes any number.

mod inbound;
pub mod options;
mod outbound;
pub mod padding;
pub mod session;

pub use inbound::build as build_inbound;
pub use outbound::build as build_outbound;

/// `C.TCPTimeout`: how long a client has to authenticate.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The `idle_session` block's members and sing-box's flat names of them.
const IDLE_SESSION: &[(&str, &str)] = &[
    ("check_interval", "idle_session_check_interval"),
    ("timeout", "idle_session_timeout"),
    ("min", "min_idle_session"),
];

pub fn decode_inbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let members = ours_config::listener_members(node, "inbound")?;
    ours_config::require_users(&members, node, "inbound")?;
    Ok(ours_config::hot_users(ours_config::decode_members::<
        options::AnyTLSInboundOptions,
    >(members, node.span)?))
}

/// `idle_session: {check_interval, timeout, min}`.
pub fn decode_outbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let members = ours_config::server_members(node, "outbound")?;
    ours_config::nested(&members, "idle_session", IDLE_SESSION)?;
    ours_config::decode_members::<options::AnyTLSOutboundOptions>(members, node.span)
}

pub const INBOUND: ours_api::Module = ours_api::Module {
    name: "anytls-inbound",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "inbounds",
            key: "anytls",
            blocks: &["tls"],
        },
        ours_api::Provide::Schema {
            name: "inbounds.anytls",
            schema: |_| ours_config::schema::inbound::<options::AnyTLSInboundOptions>(),
        },
        ours_api::Provide::Inbound {
            key: "anytls",
            decode: decode_inbound,
            build: |tag, blocks, cx| build_inbound(tag, blocks.protocol()?, blocks, cx.services),
        },
    ],
};

pub const OUTBOUND: ours_api::Module = ours_api::Module {
    name: "anytls-outbound",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "outbounds",
            key: "anytls",
            blocks: &["tls", "dial"],
        },
        ours_api::Provide::Schema {
            name: "outbounds.anytls",
            schema: |_| {
                ours_config::schema::replaced(
                    ours_config::schema::outbound::<options::AnyTLSOutboundOptions>(),
                    &[],
                    "idle_session",
                    ours_config::schema::block(ours_config::schema::fields_of::<
                        options::IdleSession,
                    >(&[])),
                )
            },
        },
        ours_api::Provide::Outbound {
            key: "anytls",
            decode: decode_outbound,
            build: |tag, blocks, cx| build_outbound(tag, blocks.protocol()?, blocks, cx),
        },
    ],
};
