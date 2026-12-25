//! What modules and the kernel agree on: inbounds, outbounds, rule-sets, DNS and the dispatcher
//! as traits; a connection's metadata, the streams and packet flows protocols hand over and the
//! actions rules decide; the identity of a configured component, where an inbound runs, and the
//! services modules publish for one another.

pub mod access;
pub mod adapter;
pub mod admin;
pub mod cache;
pub mod component;
pub mod config;
pub mod detour;
pub mod dial;
pub mod dial_table;
pub mod dispatch;
pub mod dns;
pub mod fnv;
pub mod host;
pub mod memory;
pub mod module;
pub mod mux;
pub mod network;
pub mod options;
pub mod panic;
pub mod plan;
pub mod route;
pub mod rules;
pub mod services;
pub mod session;
pub mod shard;
pub mod stream;
pub mod task;
pub mod tls;
pub mod udp;

pub use access::Access;
pub use adapter::{
    BoxFuture, Context, Dialing, Inbound, Networks, Outbound, Outbounds, RuleSet, SocketIdentity,
    Updated, unavailable,
};
pub use component::{ComponentId, ComponentKind};
pub use dial_table::DialTable;
pub use dispatch::{
    Connected, ConnectionImpact, Dispatch, DispatchControl, Guard, Policies, Routing, Veto,
};
pub use dns::{Dns, DnsCell, DnsContext, FakeIp, Lookup, Resolver};
pub use host::Host;
pub use module::{
    Build, Done, Endpoint, EndpointFactory, Extensions, Known, Module, Provide, Stage, Unit,
};
pub use network::{NetworkOptions, Selection};
pub use plan::{Change, Plan};
pub use services::Services;
pub use session::{Destination, Learned, Metadata, Network, Override, Process};
pub use shard::{Handover, ShardInfo, lock, read, write};
pub use stream::{PacketConn, Stream};
