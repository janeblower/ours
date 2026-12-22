//! DNS of ours: messages, the servers queries go to, the cache in front of them and the
//! rules that pick a server for each query.

pub mod client;
#[cfg(any(
    feature = "udp",
    feature = "tcp",
    feature = "https",
    feature = "quic",
    feature = "h3"
))]
#[allow(
    dead_code,
    reason = "shared dial helpers have different consumers in each transport combination"
)]
mod dialer;
#[cfg(feature = "fakeip")]
pub mod fakeip;
#[cfg(not(feature = "fakeip"))]
#[path = "fakeip_disabled.rs"]
pub mod fakeip;
#[cfg(feature = "hosts")]
mod hosts;
#[cfg(feature = "local")]
mod local;
#[cfg(feature = "mdns")]
mod mdns;
mod schema;
pub mod syntax;
/// The parsers of local files and LAN answers, for the fuzz targets.
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub use crate::hosts::fuzz as hosts;
    pub use crate::local::fuzz as resolv_conf;
    pub use crate::mdns::fuzz as mdns_response;
}
pub use ours_dns_types::message;
pub mod module;
mod persist;
pub use ours_dns_types::response;
pub mod router;
pub use ours_dns_types::rules;
pub mod transport;

pub use fakeip::FakeIp;
pub use message::{Message, Name, Question, Record};
pub use transport::Transport;

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "dns",
    requires: &["router", "dial", "tls", "cache"],
    provides: &[
        ours_api::Provide::Dns(module::build_with_services),
        ours_api::Provide::Section {
            key: "dns",
            kind: None,
            decode: syntax::section,
        },
        ours_api::Provide::Schema {
            name: "dns",
            schema: schema::dns,
        },
        ours_api::Provide::Source {
            section: "dns",
            expand: syntax::listeners,
        },
        ours_api::Provide::Unit(|| Box::new(module::Ranges)),
        ours_api::Provide::Point("dns_filter"),
    ],
};
