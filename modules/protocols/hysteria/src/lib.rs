//! Hysteria (sing-box `protocol/hysteria` over `sing-quic/hysteria`, protocol version 3): a
//! QUIC connection whose first stream carries the hellos that authenticate the client and fix
//! the rates, then a stream per TCP connection or UDP session, and QUIC datagrams for UDP.

mod inbound;
pub mod options;
mod outbound;
pub mod protocol;
mod udp;

pub use inbound::build as build_inbound;
pub use outbound::build as build_outbound;

use std::sync::Arc;
use std::time::Duration;

use ours_codec::types::NetworkBytesCompat;
use ours_quic::{IdleTimeout, TransportConfig, VarInt};

/// `hysteria.MbpsToBps`: bytes per second in a megabit per second.
const MBPS: u64 = 125_000;
/// `ProtocolTimeout`: how long the hellos may take.
const PROTOCOL_TIMEOUT: Duration = Duration::from_secs(10);
/// `C.TCPTimeout`: how long the QUIC handshake may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// `DefaultALPN`.
const ALPN: &str = "hysteria";

/// A rate given as `up`/`down`, else in megabits per second.
fn rate(bytes: Option<&NetworkBytesCompat>, mbps: i64) -> u64 {
    match bytes.map(|bytes| bytes.value()).filter(|&bps| bps > 0) {
        Some(bps) => bps,
        None => u64::try_from(mbps).unwrap_or(0) * MBPS,
    }
}

/// The QUIC options the deprecated fields stand in for when the new ones are not set.
#[derive(Default)]
struct Legacy {
    connection_window: u64,
    stream_window: u64,
    max_streams: i64,
    disable_mtu_discovery: bool,
}

/// The reference's transport parameters, with a controller that is told the agreed rate once
/// the hellos are through.
fn transport(
    options: &ours_config::options::QUICOptions,
    legacy: Legacy,
    server: bool,
    budget: &ours_quic::QuicWindowBudget,
) -> Result<Arc<TransportConfig>, String> {
    const STREAM_WINDOW: u32 = 8 << 20;
    let mut config = TransportConfig::default();
    config.stream_receive_window(VarInt::from_u32(STREAM_WINDOW));
    config.receive_window(VarInt::from_u32(STREAM_WINDOW / 2 * 5));
    config.max_idle_timeout(Some(
        IdleTimeout::try_from(Duration::from_secs(30)).expect("thirty seconds fit"),
    ));
    config.keep_alive_interval(Some(Duration::from_secs(10)));
    if server {
        // The reference sets no limit. quinn keeps state for every stream a peer may open.
        config.max_concurrent_bidi_streams(VarInt::from_u32(1024));
    }
    let window =
        |bytes: u64| VarInt::from_u64(bytes).map_err(|_| "receive window too large".to_string());
    if legacy.connection_window > 0 {
        config.receive_window(window(legacy.connection_window)?);
    }
    if legacy.stream_window > 0 {
        config.stream_receive_window(window(legacy.stream_window)?);
    }
    if let Ok(streams) = u32::try_from(legacy.max_streams)
        && streams > 0
    {
        config.max_concurrent_bidi_streams(streams.into());
    }
    if legacy.disable_mtu_discovery {
        config.mtu_discovery_config(None);
    }
    config.congestion_controller_factory(ours_quinn_ext::congestion::SwitchFactory::new(
        ours_quic::congestion::CubicConfig::default(),
    ));
    ours_quic::transport(&mut config, options, budget)?;
    Ok(Arc::new(config))
}

fn obfs(password: &str) -> Option<Arc<dyn ours_quinn_ext::Obfs>> {
    (!password.is_empty())
        .then(|| Arc::new(ours_quinn_ext::XPlus::new(password)) as Arc<dyn ours_quinn_ext::Obfs>)
}

/// Port hopping: the ports to hop over and how often.
const HOP: &[(&str, &str)] = &[("ports", "server_ports"), ("interval", "hop_interval")];

/// `hop: {ports, interval}`.
pub fn decode_outbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let mut members = ours_config::server_members(node, "outbound")?;
    ours_config::ungroup(&mut members, "hop", HOP, None)?;
    native(&mut members)?;
    ours_config::decode_members::<options::HysteriaOutboundOptions>(members, node.span)
}

/// The shared `quic` block, and `obfs: {xplus: {password}}` with the kind as the key, as
/// hysteria2 writes its own.
fn native(members: &mut Vec<ours_json::Member>) -> ours_codec::Result<()> {
    use ours_json::Node;
    ours_config::ungroup(members, "quic", ours_config::QUIC, None)?;
    if let Some(member) = members.iter_mut().find(|member| member.key == "obfs") {
        let span = member.value.span;
        let [kind]: [ours_json::Member; 1] = ours_config::members(&member.value, "obfs")?
            .try_into()
            .map_err(|_| {
                ours_config::error(
                    span,
                    "obfs: one kind expected, as `obfs: {xplus: {password}}`",
                )
            })?;
        if kind.key != "xplus" {
            return Err(ours_config::error(
                kind.key_span,
                format!("obfs: unknown kind `{}`, expected xplus", kind.key),
            ));
        }
        let mut fields = ours_config::members(&kind.value, "xplus")?;
        let password = ours_config::take(&mut fields, "password")
            .ok_or_else(|| ours_config::error(kind.key_span, "obfs.xplus: expected `password`"))?;
        ours_config::finish(&fields, "obfs.xplus", &["password"])?;
        member.value = Node {
            value: password.value.value,
            span: password.value.span,
        };
    }
    Ok(())
}

fn schema(part: ours_json::Value) -> ours_json::Value {
    use ours_config::schema::{block, kinded};
    kinded(
        ours_config::schema::grouped(part, "quic", ours_config::QUIC, false),
        "obfs",
        &[("xplus", block(vec!["password".into()]))],
    )
}

/// The shared `quic` block and `obfs: {xplus: {password}}`.
pub fn decode_inbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let mut members = ours_config::listener_members(node, "inbound")?;
    native(&mut members)?;
    Ok(ours_config::hot_users(ours_config::decode_members::<
        options::HysteriaInboundOptions,
    >(members, node.span)?))
}

pub const INBOUND: ours_api::Module = ours_api::Module {
    name: "hysteria-inbound",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "inbounds",
            key: "hysteria",
            blocks: &["tls"],
        },
        ours_api::Provide::Schema {
            name: "inbounds.hysteria",
            schema: |_| {
                schema(ours_config::schema::inbound::<
                    options::HysteriaInboundOptions,
                >())
            },
        },
        ours_api::Provide::Inbound {
            key: "hysteria",
            decode: decode_inbound,
            build: |tag, blocks, cx| build_inbound(tag, blocks.protocol()?, blocks, cx.services),
        },
    ],
};

pub const OUTBOUND: ours_api::Module = ours_api::Module {
    name: "hysteria-outbound",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "outbounds",
            key: "hysteria",
            blocks: &["tls", "dial"],
        },
        ours_api::Provide::Schema {
            name: "outbounds.hysteria",
            schema: |_| {
                schema(ours_config::schema::grouped(
                    ours_config::schema::outbound::<options::HysteriaOutboundOptions>(),
                    "hop",
                    HOP,
                    false,
                ))
            },
        },
        ours_api::Provide::Outbound {
            key: "hysteria",
            decode: decode_outbound,
            build: |tag, blocks, cx| build_outbound(tag, blocks.protocol()?, blocks, cx),
        },
    ],
};
