//! VLESS (sing-vmess `vless` as sing-box 1.14.4 uses it): the inbound and outbound, the
//! `xtls-rprx-vision` flow, and UDP as plain VLESS packets or XUDP.

mod conn;
mod connector;
mod inbound;
#[cfg(feature = "mux-cool")]
mod mux;
pub mod options;
mod outbound;
mod packet;
pub mod protocol;
mod vision;

pub use conn::{Conn, VlessStream};
pub use packet::{Encoding, PacketStream};
pub use vision::Vision;

pub use inbound::build as build_inbound;
pub use inbound::decode as decode_inbound;
pub use outbound::build as build_outbound;

#[cfg(not(feature = "vlessenc"))]
fn check_encryption(value: &str) -> Result<(), String> {
    if value.is_empty() || value == "none" {
        Ok(())
    } else {
        Err("VLESS encryption is not built in (feature `vlessenc`)".into())
    }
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

/// The `encryption` block's members and sing-box's flat names of them.
const ENCRYPTION: &[(&str, &str)] = &[("key", "encryption"), ("cipher", "encryption_cipher")];

/// `encryption: <key>` or `encryption: {key, cipher}`.
pub fn decode_outbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let members = ours_config::server_members(node, "outbound")?;
    let uuid = members.iter().any(|member| member.key == "uuid");
    ours_config::nested(&members, "encryption", ENCRYPTION)?;
    let decoded = ours_config::decode_members::<options::VLESSOutboundOptions>(members, node.span)?;
    if !uuid {
        return Err(ours_config::error(
            node.span,
            "outbound: `uuid` is required",
        ));
    }
    Ok(decoded)
}

pub const INBOUND: ours_api::Module = ours_api::Module {
    name: "vless-inbound",
    requires: REQUIRES,
    provides: &[
        ours_api::Provide::Blocks {
            section: "inbounds",
            key: "vless",
            blocks: BLOCKS,
        },
        ours_api::Provide::Schema {
            name: "inbounds.vless",
            schema: |_| {
                ours_config::schema::replaced(
                    ours_config::schema::inbound::<options::VLESSInboundOptions>(),
                    &[],
                    "fallbacks",
                    ours_proto::fallback::schema(),
                )
            },
        },
        ours_api::Provide::Inbound {
            key: "vless",
            decode: inbound::decode,
            build: |tag, blocks, cx| build_inbound(tag, blocks.protocol()?, blocks, cx.services),
        },
    ],
};

pub const OUTBOUND: ours_api::Module = ours_api::Module {
    name: "vless-outbound",
    requires: REQUIRES,
    provides: &[
        ours_api::Provide::Blocks {
            section: "outbounds",
            key: "vless",
            blocks: OUTBOUND_BLOCKS,
        },
        ours_api::Provide::Schema {
            name: "outbounds.vless",
            schema: |_| {
                use ours_config::schema::{block, fields_of, one_of, replaced, string};
                replaced(
                    ours_config::schema::outbound::<options::VLESSOutboundOptions>(),
                    &[],
                    "encryption",
                    one_of(vec![string(), block(fields_of::<options::Encryption>(&[]))]),
                )
            },
        },
        ours_api::Provide::Outbound {
            key: "vless",
            decode: decode_outbound,
            build: |tag, blocks, cx| build_outbound(tag, blocks.protocol()?, blocks, cx),
        },
    ],
};
