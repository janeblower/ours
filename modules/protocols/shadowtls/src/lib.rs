//! ShadowTLS (sing-box `protocol/shadowtls` over `sing-shadowtls`): a TLS handshake with a real
//! server that a client and this server only watch, then the connection itself, bare in
//! version 1, as application data records in version 2, and as records each signed with a
//! running HMAC in version 3.
//!
//! The outbound reaches the server and nothing beyond it: another outbound names it as its
//! `detour`. The inbound gives the connection to the inbound its own `detour` names.

pub mod frame;
mod inbound;
pub mod options;
mod outbound;
pub mod v2;
pub mod v3;

pub use inbound::build as build_inbound;
pub use outbound::build as build_outbound;

type Io = Box<dyn ours_api::stream::AsyncStream>;

fn into_io(stream: ours_api::Stream) -> Io {
    match stream {
        ours_api::Stream::Tcp(tcp) => Box::new(tcp),
        ours_api::Stream::Spliced(stream) => stream,
        ours_api::Stream::Boxed(stream) => stream,
    }
}

pub const INBOUND: ours_api::Module = ours_api::Module {
    name: "shadowtls-inbound",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Schema {
            name: "inbounds.shadowtls",
            schema: |_| {
                use ours_config::schema::{map_of, object, reference, replaced, string};
                let server = || object(&[("server", string()), ("dial", reference("dial"))]);
                let handshake = object(&[
                    ("server", string()),
                    ("dial", reference("dial")),
                    ("by_sni", map_of(server())),
                ]);
                replaced(
                    ours_config::schema::inbound::<options::ShadowTLSInboundOptions>(),
                    &["handshake_for_server_name"],
                    "handshake",
                    handshake,
                )
            },
        },
        ours_api::Provide::Inbound {
            key: "shadowtls",
            decode: inbound::decode,
            build: |tag, blocks, cx| build_inbound(tag, blocks.protocol()?, cx.services),
        },
    ],
};

pub const OUTBOUND: ours_api::Module = ours_api::Module {
    name: "shadowtls-outbound",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "outbounds",
            key: "shadowtls",
            blocks: &["tls", "dial"],
        },
        ours_api::Provide::Schema {
            name: "outbounds.shadowtls",
            schema: |_| ours_config::schema::outbound::<options::ShadowTLSOutboundOptions>(),
        },
        ours_api::Provide::Outbound {
            key: "shadowtls",
            decode: ours_config::dialer::<crate::options::ShadowTLSOutboundOptions>,
            build: |tag, blocks, cx| build_outbound(tag, blocks.protocol()?, blocks, cx),
        },
    ],
};
