//! TUIC v5 (sing-box `protocol/tuic` over `sing-quic/tuic`): a QUIC connection the client
//! authenticates with keying material exported from its TLS session, then a stream per TCP
//! connection and, for UDP, QUIC datagrams or a unidirectional stream per packet.

mod inbound;
pub mod options;
mod outbound;
pub mod protocol;
mod udp;

pub use inbound::build as build_inbound;
pub use outbound::build as build_outbound;

use std::sync::Arc;
use std::time::Duration;

use ours_quic::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
use ours_quic::{TransportConfig, VarInt};

/// `heartbeat`'s default.
const HEARTBEAT: Duration = Duration::from_secs(10);
/// `C.TCPTimeout`: how long the QUIC handshake may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

fn duration(value: &ours_codec::types::Duration) -> Option<Duration> {
    u64::try_from(value.as_nanos())
        .ok()
        .filter(|&nanos| nanos > 0)
        .map(Duration::from_nanos)
}

/// The transport parameters of either side, with the congestion control the options name.
fn transport(
    congestion: &str,
    options: &ours_config::options::QUICOptions,
    server: bool,
    budget: &ours_quic::QuicWindowBudget,
) -> Result<Arc<TransportConfig>, String> {
    let mut config = TransportConfig::default();
    // quic-go's stream limit, which the reference leaves as it is: quinn's smaller default
    // stalls echo-like flows. quic-go grows windows only for streams that are read, so its 15 MiB
    // connection limit is rarely the bound; quinn's windows are fixed, and unread data of a few
    // stalled streams must not use up the whole connection's credit.
    config.stream_receive_window(VarInt::from_u32(6 << 20));
    config.receive_window(VarInt::from_u32(64 << 20));
    // The reference lets a peer open any number of streams. quinn keeps state for every stream
    // a peer may open, and a `quic` relay opens one a packet.
    config.max_concurrent_uni_streams(VarInt::from_u32(1024));
    if server {
        config.max_concurrent_bidi_streams(VarInt::from_u32(1024));
    }
    match congestion {
        "" | "cubic" => config.congestion_controller_factory(Arc::new(CubicConfig::default())),
        "new_reno" => config.congestion_controller_factory(Arc::new(NewRenoConfig::default())),
        "bbr" => config.congestion_controller_factory(Arc::new(
            ours_quinn_ext::congestion::BoundedFactory::new(BbrConfig::default()),
        )),
        other => return Err(format!("unknown congestion control algorithm: {other}")),
    };
    ours_quic::transport(&mut config, options, budget)?;
    Ok(Arc::new(config))
}

/// `relay: native | quic | stream`: how UDP is carried, one choice where sing-box has a mode and
/// a flag that excludes it.
pub fn decode_outbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    use ours_config::error;
    use ours_json::{Member, Node, Value};
    let mut members = ours_config::server_members(node, "outbound")?;
    ours_config::ungroup(&mut members, "quic", ours_config::QUIC, None)?;
    if let Some(member) = members
        .iter()
        .find(|member| member.key == "udp_relay_mode" || member.key == "udp_over_stream")
    {
        return Err(error(
            member.key_span,
            format!("`{}` is `relay: native | quic | stream`", member.key),
        ));
    }
    if let Some(member) = members.iter_mut().find(|member| member.key == "relay") {
        let (key, value) = match &member.value.value {
            Value::String(mode) if mode == "native" || mode == "quic" => {
                ("udp_relay_mode", Value::String(mode.clone()))
            }
            Value::String(mode) if mode == "stream" => ("udp_over_stream", Value::Bool(true)),
            _ => {
                return Err(error(
                    member.value.span,
                    "relay: `native`, `quic` or `stream`",
                ));
            }
        };
        *member = Member {
            key: key.to_string(),
            key_span: member.key_span,
            value: Node {
                value,
                span: member.value.span,
            },
        };
    }
    ours_config::decode_members::<options::TUICOutboundOptions>(members, node.span)
}

/// The shared `quic` block.
pub fn decode_inbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let mut members = ours_config::listener_members(node, "inbound")?;
    ours_config::ungroup(&mut members, "quic", ours_config::QUIC, None)?;
    Ok(ours_config::hot_users(ours_config::decode_members::<
        options::TUICInboundOptions,
    >(members, node.span)?))
}

pub const INBOUND: ours_api::Module = ours_api::Module {
    name: "tuic-inbound",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "inbounds",
            key: "tuic",
            blocks: &["tls"],
        },
        ours_api::Provide::Schema {
            name: "inbounds.tuic",
            schema: |_| {
                ours_config::schema::grouped(
                    ours_config::schema::inbound::<options::TUICInboundOptions>(),
                    "quic",
                    ours_config::QUIC,
                    false,
                )
            },
        },
        ours_api::Provide::Inbound {
            key: "tuic",
            decode: decode_inbound,
            build: |tag, blocks, cx| build_inbound(tag, blocks.protocol()?, blocks, cx.services),
        },
    ],
};

pub const OUTBOUND: ours_api::Module = ours_api::Module {
    name: "tuic-outbound",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "outbounds",
            key: "tuic",
            blocks: &["tls", "dial"],
        },
        ours_api::Provide::Schema {
            name: "outbounds.tuic",
            schema: |_| {
                ours_config::schema::replaced(
                    ours_config::schema::grouped(
                        ours_config::schema::outbound::<options::TUICOutboundOptions>(),
                        "quic",
                        ours_config::QUIC,
                        false,
                    ),
                    &["udp_relay_mode", "udp_over_stream"],
                    "relay",
                    ours_config::schema::strings(&["native", "quic", "stream"]),
                )
            },
        },
        ours_api::Provide::Outbound {
            key: "tuic",
            decode: decode_outbound,
            build: |tag, blocks, cx| build_outbound(tag, blocks.protocol()?, blocks, cx),
        },
    ],
};
