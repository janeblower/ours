//! Shadowsocks: the legacy AEAD methods and the 2022 ones sing-box 1.14.4 carries, for the
//! inbound and the outbound, over TCP and UDP.
//!
//! The 2022 methods carry single-key and multi-user servers. The outbound takes the SIP003
//! plugins sing-box builds in, UDP over TCP and the `mux` block; the inbound takes `mux` and UoT.
//! Relay servers (`destinations`) are refused while they are built. The stream cipher methods
//! (`rc4-md5`, `aes-*-ctr`, `aes-*-cfb`, `chacha20-ietf`) are not carried.

mod crypto;
mod inbound;
mod method;
pub mod options;
mod outbound;
mod plugin;
mod replay;
mod request;
mod stream;
mod udp;
mod window;

pub use crypto::psk_hash as psk_hash_of;
pub use crypto::{Cipher, Nonce, open_length, open_payload};
pub use inbound::build as build_inbound;
pub use method::{LEGACY, METHODS_2022, Method, base64_psk};
pub use outbound::build as build_outbound;
pub use replay::{REPLAY_WINDOW, ReplayFilter};
pub use request::{Identified, Request, read_request, read_request_multi};
pub use stream::{ServerRead, Stream};
pub use udp::{
    ClientPacketConn, ClientSession, Opened, Sessions, open_reply, seal_client, seal_server,
};
pub use window::Window;

/// `plugin: {<name>: <options>}`: the options mean something only to the plugin they are for.
pub fn decode_outbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let mut members = ours_config::server_members(node, "outbound")?;
    if let Some(member) = members.iter().find(|member| member.key == "plugin_opts") {
        return Err(ours_config::error(
            member.key_span,
            "`plugin_opts` is the value in `plugin: {<name>: <options>}`",
        ));
    }
    if let Some(index) = members.iter().position(|member| member.key == "plugin") {
        let member = members.remove(index);
        let span = member.value.span;
        let [named]: [ours_json::Member; 1] = ours_config::members(&member.value, "plugin")?
            .try_into()
            .map_err(|_| {
                ours_config::error(span, "plugin: one plugin, as `plugin: {<name>: <options>}`")
            })?;
        let name = ours_json::Node {
            value: ours_json::Value::String(named.key.clone()),
            span: named.key_span,
        };
        members.insert(
            index,
            ours_json::Member {
                key: "plugin".to_string(),
                key_span: member.key_span,
                value: name,
            },
        );
        if !matches!(named.value.value, ours_json::Value::Null) {
            members.insert(
                index + 1,
                ours_json::Member {
                    key: "plugin_opts".to_string(),
                    ..named
                },
            );
        }
    }
    ours_config::decode_members::<options::ShadowsocksOutboundOptions>(members, node.span)
}

#[cfg(all(feature = "v2ray-plugin", feature = "mux"))]
const REQUIRES: &[&str] = &["dial", "mux", "tls", "transport", "transport-ws"];
#[cfg(all(feature = "v2ray-plugin", not(feature = "mux")))]
const REQUIRES: &[&str] = &["dial", "tls", "transport", "transport-ws"];
#[cfg(all(feature = "mux", not(feature = "v2ray-plugin")))]
const REQUIRES: &[&str] = &["dial", "mux"];
#[cfg(not(any(feature = "mux", feature = "v2ray-plugin")))]
const REQUIRES: &[&str] = &["dial"];
#[cfg(feature = "mux")]
const BLOCKS: &[&str] = &["mux"];
#[cfg(not(feature = "mux"))]
const BLOCKS: &[&str] = &[];
#[cfg(feature = "mux")]
const OUTBOUND_BLOCKS: &[&str] = &["dial", "mux"];
#[cfg(not(feature = "mux"))]
const OUTBOUND_BLOCKS: &[&str] = &["dial"];

pub const INBOUND: ours_api::Module = ours_api::Module {
    name: "shadowsocks-inbound",
    requires: REQUIRES,
    provides: &[
        ours_api::Provide::Blocks {
            section: "inbounds",
            key: "shadowsocks",
            blocks: BLOCKS,
        },
        ours_api::Provide::Schema {
            name: "inbounds.shadowsocks",
            schema: |_| {
                ours_config::schema::without(
                    ours_config::schema::inbound::<options::ShadowsocksInboundOptions>(),
                    &["managed", "destinations"],
                )
            },
        },
        ours_api::Provide::Inbound {
            key: "shadowsocks",
            decode: ours_config::listener_with_users::<crate::options::ShadowsocksInboundOptions>,
            build: |tag, blocks, cx| build_inbound(tag, blocks.protocol()?, blocks, cx.services),
        },
    ],
};

pub const OUTBOUND: ours_api::Module = ours_api::Module {
    name: "shadowsocks-outbound",
    requires: REQUIRES,
    provides: &[
        ours_api::Provide::Blocks {
            section: "outbounds",
            key: "shadowsocks",
            blocks: OUTBOUND_BLOCKS,
        },
        ours_api::Provide::Schema {
            name: "outbounds.shadowsocks",
            schema: |_| {
                use ours_config::schema::{any, object, outbound, replaced};
                replaced(
                    outbound::<options::ShadowsocksOutboundOptions>(),
                    &["plugin_opts"],
                    "plugin",
                    object(&[
                        ("obfs-local", any()),
                        #[cfg(feature = "v2ray-plugin")]
                        ("v2ray-plugin", any()),
                    ]),
                )
            },
        },
        ours_api::Provide::Outbound {
            key: "shadowsocks",
            decode: decode_outbound,
            build: |tag, blocks, cx| build_outbound(tag, blocks.protocol()?, blocks, cx),
        },
    ],
};
