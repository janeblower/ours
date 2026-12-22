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

/// A rate given as `up`/`down`, else in megabits per second as the option `field`.
fn rate(bytes: Option<&NetworkBytesCompat>, field: &str, mbps: i64) -> Result<u64, String> {
    match bytes.map(|bytes| bytes.value()).filter(|&bps| bps > 0) {
        Some(bps) => Ok(bps),
        None => u64::try_from(mbps)
            .ok()
            .and_then(|mbps| mbps.checked_mul(MBPS))
            .ok_or_else(|| format!("{field}: {mbps} is out of range")),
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
    // The reference's windows are fixed: its transport parameters give them whole.
    config.initial_stream_receive_window(None);
    config.initial_receive_window(None);
    Ok(Arc::new(config))
}

fn obfs(options: &options::Obfs) -> Option<Arc<dyn ours_quinn_ext::Obfs>> {
    (!options.password.is_empty()).then(|| {
        Arc::new(ours_quinn_ext::XPlus::new(&options.password)) as Arc<dyn ours_quinn_ext::Obfs>
    })
}

/// The `hop` block's members and sing-box's flat names of them.
const HOP: &[(&str, &str)] = &[("ports", "server_ports"), ("interval", "hop_interval")];

/// `hop: {ports, interval}`, the shared `quic` block and `obfs: {xplus: {password}}`.
pub fn decode_outbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let members = ours_config::server_members(node, "outbound")?;
    ours_config::nested(&members, "hop", HOP)?;
    ours_config::nested(&members, "quic", ours_config::QUIC)?;
    ours_config::decode_members::<options::HysteriaOutboundOptions>(members, node.span)
}

fn schema(part: ours_json::Value) -> ours_json::Value {
    use ours_config::schema::{block, object, replaced};
    replaced(
        ours_config::schema::quic(part),
        &[],
        "obfs",
        object(&[("xplus", block(vec!["password".into()]))]),
    )
}

/// The shared `quic` block and `obfs: {xplus: {password}}`.
pub fn decode_inbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let members = ours_config::listener_members(node, "inbound")?;
    ours_config::nested(&members, "quic", ours_config::QUIC)?;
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
                use ours_config::schema::{block, fields_of, replaced};
                schema(replaced(
                    ours_config::schema::outbound::<options::HysteriaOutboundOptions>(),
                    &[],
                    "hop",
                    block(fields_of::<options::Hop>(&[])),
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

#[cfg(test)]
mod tests {
    #[test]
    fn a_rate_out_of_range_is_refused() {
        assert_eq!(super::rate(None, "up_mbps", 8), Ok(1_000_000));
        assert!(super::rate(None, "up_mbps", -5).is_err());
        assert!(super::rate(None, "up_mbps", i64::MAX).is_err());
    }
}
