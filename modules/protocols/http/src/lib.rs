//! HTTP proxying: the `http` inbound and outbound.
//!
//! The inbound is the HTTP proxy server of [`ours_proto::http`], which the `mixed` inbound shares;
//! this module builds it with the TLS server of its `tls` block.
//!
//! The outbound is an HTTP/1.1 `CONNECT` client through an upstream proxy, with `path`,
//! `headers`, `tls` and Basic authentication (`protocol/http/outbound.go`, sing's
//! `protocol/http`).

pub mod options;
mod outbound;

use std::sync::Arc;

use ours_api::tls::TlsServer;
use ours_api::{Inbound, Services};
use ours_proto::http::options::HTTPMixedInboundOptions;

pub use outbound::{Outbound as HttpOutbound, ResponseHead, build as build_outbound};

/// An `http` inbound: HTTP/1.x proxy requests, with the TLS of its `tls` block, built by the
/// TLS factory in `services`.
pub fn build_inbound(
    tag: &str,
    options: &HTTPMixedInboundOptions,
    blocks: &ours_api::config::Blocks,
    services: &Services,
) -> Result<Arc<dyn Inbound>, String> {
    ours_proto::http::build(tag, options, || tls(options, blocks, services), services)
}

/// The TLS server of an `http` or `mixed` inbound: the one its `tls` block configures, if any.
pub fn tls(
    options: &HTTPMixedInboundOptions,
    blocks: &ours_api::config::Blocks,
    services: &Services,
) -> Result<Option<Arc<dyn TlsServer>>, String> {
    match ours_tls_options::block::inbound(blocks, &options.tls)? {
        Some(tls) => Ok(Some(
            ours_tls_options::Tls::of(services)?.server(&ours_proto::http::enabled(tls))?,
        )),
        None => Ok(None),
    }
}

pub const INBOUND: ours_api::Module = ours_api::Module {
    name: "http-inbound",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "inbounds",
            key: "http",
            blocks: &["tls"],
        },
        ours_api::Provide::Schema {
            name: "inbounds.http",
            schema: |_| {
                ours_config::schema::without(
                    ours_config::schema::inbound::<HTTPMixedInboundOptions>(),
                    &["domain_resolver", "set_system_proxy"],
                )
            },
        },
        ours_api::Provide::Inbound {
            key: "http",
            decode: ours_config::listener_with_unique_users::<HTTPMixedInboundOptions>,
            build: |tag, blocks, cx| build_inbound(tag, blocks.protocol()?, blocks, cx.services),
        },
    ],
};

pub const OUTBOUND: ours_api::Module = ours_api::Module {
    name: "http-outbound",
    requires: &["dial", "tls"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "outbounds",
            key: "http",
            blocks: &["tls", "dial"],
        },
        ours_api::Provide::Schema {
            name: "outbounds.http",
            schema: |_| ours_config::schema::outbound::<options::HTTPOutboundOptions>(),
        },
        ours_api::Provide::Outbound {
            key: "http",
            decode: ours_config::dialer::<crate::options::HTTPOutboundOptions>,
            build: |tag, blocks, cx| build_outbound(tag, blocks.protocol()?, blocks, cx),
        },
    ],
};
