//! Hysteria2 (sing-box `protocol/hysteria2` over `sing-quic/hysteria2`): a QUIC connection the
//! client authenticates with one HTTP/3 request, then a stream per TCP connection and QUIC
//! datagrams for UDP, at a rate the two sides agree on.

mod inbound;
pub mod masquerade;
pub mod options;
mod outbound;
pub mod protocol;

pub use inbound::build as build_inbound;
pub use outbound::build as build_outbound;

use std::sync::Arc;
use std::time::Duration;

use ours_quic::{IdleTimeout, TransportConfig, VarInt};

/// `hysteria.MbpsToBps`: bytes per second in a megabit per second.
const MBPS: u64 = 125_000;
/// `mbps` of the option `field` in bytes per second.
fn bps(field: &str, mbps: i64) -> Result<u64, String> {
    u64::try_from(mbps)
        .ok()
        .and_then(|mbps| mbps.checked_mul(MBPS))
        .ok_or_else(|| format!("{field}: {mbps} is out of range"))
}

/// `C.TCPTimeout`: how long the handshake and the authentication may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// The reference's transport parameters, with BBR of `bbr_profile` (bounded on heavy loss) until
/// a rate is agreed, and Brutal's reports under `brutal_debug`'s label once one is.
fn transport_config(
    options: &ours_config::options::QUICOptions,
    server: bool,
    bbr_profile: &str,
    brutal_debug: Option<&str>,
    budget: &ours_quic::QuicWindowBudget,
) -> Result<TransportConfig, String> {
    let mut config = TransportConfig::default();
    config.stream_receive_window(VarInt::from_u32(8 << 20));
    config.receive_window(VarInt::from_u32(20 << 20));
    config.max_idle_timeout(Some(
        IdleTimeout::try_from(Duration::from_secs(30)).expect("thirty seconds fit"),
    ));
    config.keep_alive_interval(Some(Duration::from_secs(10)));
    if server {
        // The reference sets no limit. quinn keeps state for every stream a peer may open, so
        // the limit is what one client's connections at a time can reasonably be.
        config.max_concurrent_bidi_streams(VarInt::from_u32(1024));
    } else {
        // The client's HTTP/3, as quic-go's, takes no streams from the server.
        config.max_concurrent_bidi_streams(VarInt::from_u32(0));
    }
    let bbr = ours_quinn_ext::congestion::BoundedFactory::new(ours_quinn_ext::congestion::bbr(
        bbr_profile,
    )?);
    config.congestion_controller_factory(match brutal_debug {
        Some(label) => ours_quinn_ext::congestion::SwitchFactory::debugged(bbr, label),
        None => ours_quinn_ext::congestion::SwitchFactory::new(bbr),
    });
    ours_quic::transport(&mut config, options, budget)?;
    // The reference's windows are fixed: its transport parameters give them whole.
    config.initial_stream_receive_window(None);
    config.initial_receive_window(None);
    Ok(config)
}

fn obfs(
    options: &crate::options::Hysteria2Obfs,
) -> Result<Option<Arc<dyn ours_quinn_ext::Obfs>>, String> {
    if options.type_name.is_empty() {
        return Ok(None);
    }
    if options.password.is_empty() {
        return Err("missing obfs password".to_string());
    }
    match options.type_name.as_str() {
        "salamander" => Ok(Some(Arc::new(ours_quinn_ext::Salamander::new(
            &options.password,
        )))),
        "gecko" => Ok(Some(Arc::new(ours_quinn_ext::Gecko::new(
            &options.password,
            options.gecko_options.min_packet_size,
            options.gecko_options.max_packet_size,
        )?))),
        other => Err(format!("unknown obfs type: {other}")),
    }
}

/// The `hop` block's members and sing-box's flat names of them.
const HOP: &[(&str, &str)] = &[
    ("ports", "server_ports"),
    ("interval", "hop_interval"),
    ("interval_max", "hop_interval_max"),
];

fn obfs_schema() -> [(&'static str, ours_json::Value); 2] {
    [
        (
            "salamander",
            ours_config::schema::block(vec!["password".into()]),
        ),
        (
            "gecko",
            ours_config::schema::block(vec![
                "password".into(),
                "min_packet_size".into(),
                "max_packet_size".into(),
            ]),
        ),
    ]
}

/// `obfs: {salamander: {password}}`: the kind is the key.
pub fn decode_inbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let members = ours_config::listener_members(node, "inbound")?;
    ours_config::nested(&members, "quic", ours_config::QUIC)?;
    Ok(ours_config::hot_users(ours_config::decode_members::<
        options::Hysteria2InboundOptions,
    >(members, node.span)?))
}

/// `hop: {ports, interval, interval_max}` and `obfs: {salamander: {password}}`.
pub fn decode_outbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let members = ours_config::server_members(node, "outbound")?;
    ours_config::nested(&members, "hop", HOP)?;
    ours_config::nested(&members, "quic", ours_config::QUIC)?;
    ours_config::decode_members::<options::Hysteria2OutboundOptions>(members, node.span)
}

pub const INBOUND: ours_api::Module = ours_api::Module {
    name: "hysteria2-inbound",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "inbounds",
            key: "hysteria2",
            blocks: &["tls"],
        },
        ours_api::Provide::Schema {
            name: "inbounds.hysteria2",
            schema: |_| {
                use ours_config::schema::{object, quic, replaced};
                replaced(
                    quic(ours_config::schema::inbound::<
                        options::Hysteria2InboundOptions,
                    >()),
                    &[],
                    "obfs",
                    object(&obfs_schema()),
                )
            },
        },
        ours_api::Provide::Inbound {
            key: "hysteria2",
            decode: decode_inbound,
            build: |tag, blocks, cx| build_inbound(tag, blocks.protocol()?, blocks, cx.services),
        },
    ],
};

pub const OUTBOUND: ours_api::Module = ours_api::Module {
    name: "hysteria2-outbound",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "outbounds",
            key: "hysteria2",
            blocks: &["tls", "dial"],
        },
        ours_api::Provide::Schema {
            name: "outbounds.hysteria2",
            schema: |_| {
                use ours_config::schema::{block, fields_of, object, quic, replaced};
                let part = replaced(
                    ours_config::schema::outbound::<options::Hysteria2OutboundOptions>(),
                    &[],
                    "hop",
                    block(fields_of::<options::Hop>(&[])),
                );
                replaced(quic(part), &[], "obfs", object(&obfs_schema()))
            },
        },
        ours_api::Provide::Outbound {
            key: "hysteria2",
            decode: decode_outbound,
            build: |tag, blocks, cx| build_outbound(tag, blocks.protocol()?, blocks, cx),
        },
    ],
};

#[cfg(test)]
mod tests {
    #[test]
    fn a_rate_out_of_range_is_refused() {
        assert_eq!(super::bps("up_mbps", 8), Ok(1_000_000));
        assert!(super::bps("up_mbps", -5).is_err());
        assert!(super::bps("up_mbps", i64::MAX).is_err());
    }
}
