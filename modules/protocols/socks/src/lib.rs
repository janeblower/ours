//! SOCKS4, SOCKS4a and SOCKS5: the inbound sing-box's `socks` inbound is, and the outbound its
//! `socks` outbound is (sing-box 1.14.4, `protocol/socks` over `sing/protocol/socks`). The inbound
//! is the SOCKS server of [`ours_proto::socks`], which the `mixed` inbound shares.

pub mod options;
mod outbound;

use ours_proto::socks::options::SocksInboundOptions;

pub use outbound::build as build_outbound;

pub const INBOUND: ours_api::Module = ours_api::Module {
    name: "socks-inbound",
    requires: &["dial"],
    provides: &[
        ours_api::Provide::Schema {
            name: "inbounds.socks",
            schema: |_| {
                ours_config::schema::without(
                    ours_config::schema::inbound::<SocksInboundOptions>(),
                    &["domain_resolver"],
                )
            },
        },
        ours_api::Provide::Inbound {
            key: "socks",
            decode: ours_config::listener_with_users::<SocksInboundOptions>,
            build: |tag, blocks, cx| ours_proto::socks::build(tag, blocks.protocol()?, cx.services),
        },
    ],
};

pub const OUTBOUND: ours_api::Module = ours_api::Module {
    name: "socks-outbound",
    requires: &["dial"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "outbounds",
            key: "socks",
            blocks: &["dial"],
        },
        ours_api::Provide::Schema {
            name: "outbounds.socks",
            schema: |_| ours_config::schema::outbound::<options::SOCKSOutboundOptions>(),
        },
        ours_api::Provide::Outbound {
            key: "socks",
            decode: ours_config::dialer::<crate::options::SOCKSOutboundOptions>,
            build: |tag, blocks, cx| build_outbound(tag, blocks.protocol()?, blocks, cx),
        },
    ],
};
