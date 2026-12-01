//! Trojan (sing-box `protocol/trojan` and the service of `transport/trojan`): the inbound and
//! outbound, over TLS that both sides always use, and UDP carried inside the TCP connection.
//!
//! A client opens a TLS connection and writes its password's SHA-224 as hex, a CRLF, the command,
//! the destination and a CRLF. The server answers nothing; from then on the connection carries the
//! stream, or packets each after a destination and a length.

mod conn;
mod inbound;
#[cfg(feature = "mux-smux")]
mod mux;
pub mod options;
mod outbound;
pub mod protocol;
pub mod replay;
mod udp;

pub use inbound::{build as build_inbound, build_with as build_inbound_with};
pub use outbound::build as build_outbound;
pub use protocol::{Key, key};
pub use replay::ReplayFilter;
pub use udp::PacketConn;

use ours_tls_options::InboundTLSOptions;

/// `C.TCPTimeout`: the TLS handshake timeout when the options set none.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

fn handshake_timeout(options: &InboundTLSOptions) -> std::time::Duration {
    u64::try_from(options.handshake_timeout.as_nanos())
        .ok()
        .filter(|&nanos| nanos > 0)
        .map_or(HANDSHAKE_TIMEOUT, std::time::Duration::from_nanos)
}

/// `fallbacks: [{server: host:port, name, alpn, path, xver}]`, as the `vless` inbound writes
/// them: sing-box's `fallback` and `fallback_for_alpn` are rules of that list here.
pub fn decode_inbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let mut members = ours_config::listener_members(node, "inbound")?;
    let hints = [
        (
            "fallback",
            "`fallback` is a rule of `fallbacks`: `- server: host:port`",
        ),
        (
            "fallback_for_alpn",
            "`fallback_for_alpn` is a rule of `fallbacks`: `- {alpn: h2, server: host:port}`",
        ),
    ];
    if let Some((member, hint)) = members.iter().find_map(|member| {
        hints
            .iter()
            .find(|(key, _)| member.key == *key)
            .map(|(_, hint)| (member, hint))
    }) {
        return Err(ours_config::error(member.key_span, *hint));
    }
    ours_proto::fallback::native(&mut members)?;
    Ok(ours_config::hot_users(ours_config::decode_members::<
        options::TrojanInboundOptions,
    >(members, node.span)?))
}

#[cfg(feature = "mux")]
const REQUIRES: &[&str] = &["dial", "tls", "transport", "mux"];
#[cfg(not(feature = "mux"))]
const REQUIRES: &[&str] = &["dial", "tls", "transport"];
#[cfg(feature = "mux")]
const BLOCKS: &[&str] = &["tls", "transport", "mux"];
#[cfg(not(feature = "mux"))]
const BLOCKS: &[&str] = &["tls", "transport"];
#[cfg(feature = "mux")]
const OUTBOUND_BLOCKS: &[&str] = &["tls", "transport", "mux", "dial"];
#[cfg(not(feature = "mux"))]
const OUTBOUND_BLOCKS: &[&str] = &["tls", "transport", "dial"];

pub const INBOUND: ours_api::Module = ours_api::Module {
    name: "trojan-inbound",
    requires: REQUIRES,
    provides: &[
        ours_api::Provide::Blocks {
            section: "inbounds",
            key: "trojan",
            blocks: BLOCKS,
        },
        ours_api::Provide::Schema {
            name: "inbounds.trojan",
            schema: |_| {
                let inbound = ours_config::schema::inbound::<options::TrojanInboundOptions>();
                ours_config::schema::replaced(
                    inbound,
                    &["fallback", "fallback_for_alpn"],
                    "fallbacks",
                    ours_proto::fallback::schema(),
                )
            },
        },
        ours_api::Provide::Inbound {
            key: "trojan",
            decode: decode_inbound,
            build: |tag, blocks, cx| build_inbound(tag, blocks.protocol()?, blocks, cx.services),
        },
    ],
};

pub const OUTBOUND: ours_api::Module = ours_api::Module {
    name: "trojan-outbound",
    requires: REQUIRES,
    provides: &[
        ours_api::Provide::Blocks {
            section: "outbounds",
            key: "trojan",
            blocks: OUTBOUND_BLOCKS,
        },
        ours_api::Provide::Schema {
            name: "outbounds.trojan",
            schema: |_| ours_config::schema::outbound::<options::TrojanOutboundOptions>(),
        },
        ours_api::Provide::Outbound {
            key: "trojan",
            decode: ours_config::dialer::<crate::options::TrojanOutboundOptions>,
            build: |tag, blocks, cx| build_outbound(tag, blocks.protocol()?, blocks, cx),
        },
    ],
};
