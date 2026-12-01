//! DNS filtering as AdGuard Home does it: block lists and allow lists in AdGuard, hosts and
//! domain syntax, rules of the section, per-client settings, statistics and a query log.
//!
//! The DNS asks the filter through the hook of `ours_dns_types::filter` once the DNS rules have
//! picked an upstream, before its cache; upstreams and rules with `skip_adblock` are not asked.
//! The section applies in place: a reload swaps the filter, the DNS stays as it is.

pub mod api;
pub mod engine;
pub mod list;
pub mod names;
pub mod querylog;
pub mod rules;
pub mod runtime;
mod schema;
pub mod stats;
pub mod syntax;

/// The name the rules of the section go by, beside the lists.
pub const RULES: &str = "rules";

static SKIP: ours_dns_types::filter::Skip = ours_dns_types::filter::Skip {
    description: "queries of this upstream or rule are not filtered by adblock",
};

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "adblock",
    requires: &["dns", "dial", "tls"],
    provides: &[
        ours_api::Provide::Section {
            key: "adblock",
            kind: Some(ours_api::ComponentKind::Other("adblock")),
            decode: syntax::section,
        },
        ours_api::Provide::Schema {
            name: "adblock",
            schema: schema::adblock,
        },
        ours_api::Provide::Extension {
            point: "dns_filter",
            key: "skip_adblock",
            value: &SKIP,
        },
        ours_api::Provide::Unit(|| Box::<runtime::Unit>::default()),
    ],
};
