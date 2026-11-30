//! The MTProto proxy inbound, as Telegram's clients speak to it with an `ee` secret: a fake TLS
//! handshake that the secret signs, then obfuscated2 in TLS application records. The inbound
//! decrypts the client's side, encrypts it again for the datacenter the client asked for and hands
//! routing a TCP connection to that datacenter; a connection the secret does not sign goes to a
//! fallback, so the port answers a prober as the site it stands in front of.
//!
//! Telegram's own middle proxies (and with them sponsored channels) are not spoken to.

pub mod faketls;
mod inbound;
pub mod obfs;
pub mod options;
mod relay;

pub use inbound::build;

pub fn decode_inbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let mut members = ours_config::listener_members(node, "inbound")?;
    ours_proto::fallback::native(&mut members)?;
    Ok(ours_config::hot_users(ours_config::decode_members::<
        options::MtprotoInboundOptions,
    >(members, node.span)?))
}

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "mtproto",
    requires: &[],
    provides: &[
        ours_api::Provide::Schema {
            name: "inbounds.mtproto",
            schema: |_| {
                ours_config::schema::replaced(
                    ours_config::schema::inbound::<options::MtprotoInboundOptions>(),
                    &[],
                    "fallbacks",
                    ours_proto::fallback::schema(),
                )
            },
        },
        ours_api::Provide::Inbound {
            key: "mtproto",
            decode: decode_inbound,
            build: |tag, blocks, cx| build(tag, blocks.protocol()?, cx.services),
        },
    ],
};
