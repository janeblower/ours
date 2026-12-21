//! The kernel: builds a configuration's components through the modules the binary lists, starts
//! them on the runtime's shards, and carries a reload out by the plan between two
//! configurations.

pub mod adapter;
pub mod graph;
pub mod instance;
pub mod modules;
pub mod plan;
pub mod runtime;

pub use adapter::{no_rule_sets, no_rules};
pub use graph::{Component, Graph};
pub use instance::{Instance, Reloaded, failed_outbound};
pub use modules::Modules;
pub use ours_api::dns::no_dns;
pub use ours_api::module::DnsFactory;
pub use plan::PlanBetween;
pub use runtime::{Layout, Runtime};
