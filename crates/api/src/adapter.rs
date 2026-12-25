//! What inbounds, outbounds and rule-sets are to the rest of the process.

use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use crate::config::Blocks;

use crate::dial_table::DialTable;
use crate::dispatch::Dispatch;
use crate::dns::DnsCell;
use crate::services::Services;
use crate::session::Metadata;
use crate::shard::{Handover, ShardInfo};
use crate::stream::{PacketConn, Stream};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What an inbound's listening sockets are bound with. A reload hands the sockets of a running
/// inbound to a successor of the same type that reports the same.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SocketIdentity {
    /// The address as the inbound has it written; empty for none.
    pub address: String,
    pub port: u16,
    pub bind_interface: String,
    pub routing_mark: u32,
    pub reuse_addr: bool,
    pub netns: String,
}

/// Which of TCP and UDP an inbound's listening sockets take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Networks {
    pub tcp: bool,
    pub udp: bool,
}

impl Networks {
    pub const TCP: Networks = Networks {
        tcp: true,
        udp: false,
    };
    pub const UDP: Networks = Networks {
        tcp: false,
        udp: true,
    };
}

/// Accepts connections and hands them to the dispatcher.
pub trait Inbound: Send + Sync {
    /// What its listening sockets are bound with; `None` when it names no address to listen on.
    fn socket_identity(&self) -> Option<SocketIdentity> {
        None
    }

    /// The networks of the sockets [`socket_identity`](Inbound::socket_identity) describes: two
    /// inbounds on one address collide only in a network both take.
    fn networks(&self) -> Networks {
        Networks::TCP
    }

    /// The effective fragmentation policy of a UDP listener this inbound can hand over.
    /// Per-session UDP sockets are opened afresh and have no handover policy.
    fn udp_listener_fragmentation(&self) -> Option<bool> {
        None
    }

    /// Opens this shard's listening sockets and starts accepting on them; called once per shard,
    /// inside the shard's runtime. A failure leaves nothing open on that shard.
    ///
    /// A reload starts the replacement inbound before closing the one it replaces, so
    /// `shard.owned` says whether taking the address over is the caller's job: a reload hands
    /// this shard's sockets over (`Shard` takes them back to `owned`) and starts the inbounds
    /// that wait for them instead.
    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()>;

    /// Stops accepting on every shard; the future resolves once the listening sockets are
    /// closed, so their addresses can be bound again. Connections already handed over keep
    /// running, unless the inbound [carries](Inbound::carries_connections) them.
    fn close(&self) -> BoxFuture<'static, ()>;

    /// Whether the connections live on what the inbound opened, such as a QUIC endpoint, and end
    /// with it.
    fn carries_connections(&self) -> bool {
        false
    }

    /// Applies a change a reload made without rebuilding this inbound (see `Graph`): what its
    /// decoder leaves out of the block's cold form, such as users. It affects the connections
    /// opened after it; those of a removed or changed user are closed by the kernel, and sessions
    /// end with the user's [`Access`](crate::Access). Called once the new routing is in place.
    fn validate_hot(&self, _blocks: &Blocks) -> Result<(), String> {
        Ok(())
    }

    fn hot_changed(&self, _blocks: &Blocks) {}

    /// Called once the inbound is built, with what an inbound that dials needs: the context
    /// its dialers are made from and the outbound table their `detour` resolves in.
    fn attach(&self, _cx: &Context<'_>, _table: &Arc<DialTable>) -> Result<(), String> {
        Ok(())
    }

    /// Takes a connection another inbound names this one as the `detour` of, as if a client at
    /// `source` had connected here.
    fn inject(
        &self,
        _dispatcher: &Arc<dyn Dispatch>,
        _stream: Stream,
        _source: std::net::SocketAddr,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this inbound cannot be a detour",
        ))
    }

    /// Takes a packet flow another inbound names this one as the `detour` of, as if a client at
    /// `source` sent it here: `conn` yields what the client sent and the address it sent it to,
    /// and takes the replies back.
    fn inject_packet(
        &self,
        _dispatcher: &Arc<dyn Dispatch>,
        _conn: Box<dyn PacketConn>,
        _source: std::net::SocketAddr,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this inbound cannot be a UDP detour",
        ))
    }
}

/// Last completed per-member URL-test delay in milliseconds.
pub type ProbeDelays = Vec<(String, Option<u16>)>;

/// Selection and health of an outbound group.
pub trait Group: Send + Sync {
    /// The selected TCP member of a group; if there is one.
    fn selected(&self) -> Option<String>;
    /// The choice for a particular network (URL-test can choose different TCP/UDP members).
    fn selected_for(&self, _network: crate::Network) -> Option<String> {
        self.selected()
    }
    /// Every member connections of `network` go to now, the best first: more than one with `pick`.
    fn chosen_for(&self, network: crate::Network) -> Vec<String> {
        self.selected_for(network).into_iter().collect()
    }
    /// Freezes a group's choice against this routing snapshot before a connection is tracked.
    fn resolve_group(
        &self,
        table: &std::collections::HashMap<String, Arc<dyn Outbound>>,
        metadata: &crate::Metadata,
    ) -> Arc<dyn Outbound>;
    /// Transfers a selector's explicit live choice into a rebuilt group without mutating it.
    fn inherit_selection(&self, previous: &dyn Group);
    fn configured_selection(&self) -> Option<&str>;
    fn selection_is_manual(&self) -> bool;
    /// The configured group members, in order.
    fn members(&self) -> Vec<String>;
    /// Probes the members now; the choice of a selector stays.
    fn probe_once(&self) -> BoxFuture<'_, Result<ProbeDelays, String>>;
    /// Last probe results, in milliseconds.
    fn probe_delays(&self) -> ProbeDelays;
    /// The members a probe running now still waits for.
    fn pending(&self) -> Vec<String>;
    /// When the last probe ended.
    fn probed(&self) -> Option<std::time::SystemTime>;
    /// The member chosen by hand that is no longer in the group, until another is chosen.
    fn gone(&self) -> Option<String>;
    /// Changes a selector's member. URL-test groups select by their probe results.
    fn select(&self, tag: &str) -> Result<(), String>;
}

/// Opens connections to a destination.
pub trait Outbound: Send + Sync {
    fn kind(&self) -> &'static str;

    fn tag(&self) -> &str;

    /// The proxy server this outbound connects through, for messages that name it; `None` for
    /// an outbound that connects to the destination itself or to no single server.
    fn server(&self) -> Option<&crate::session::Destination> {
        None
    }

    /// The state of its own the dashboard shows, such as a tunnel's peers; `None` for none.
    fn status(&self) -> Option<ours_json::Value> {
        None
    }

    /// Whether opening a connection waits for the server to accept it, so that a refusal fails
    /// `connect_stream` and a connection that ends unanswered later is the destination's doing.
    fn accepted_on_open(&self) -> bool {
        false
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>>;

    fn connect_packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>>;

    /// Whether this outbound can carry the requested network.
    fn supports(&self, _network: crate::Network) -> bool {
        true
    }
    /// Whether it takes a connection where the kernel's own forwarding would: a `direct` that
    /// dials with no settings of its own.
    fn transparent(&self) -> bool {
        false
    }
    /// Whether a probe must warm a reusable multiplexed session first.
    fn multiplex(&self) -> bool {
        false
    }
    /// Group selection and probing, when this outbound aggregates other outbounds.
    fn as_group(&self) -> Option<&dyn Group> {
        None
    }

    /// A frozen group's immediate member; ordinary outbounds have none.
    fn connection_member(&self) -> Option<&Arc<dyn Outbound>> {
        None
    }
    /// Hands over the services of the configuration that runs, the cache file among them.
    fn attach_services(&self, _services: &Services) {}
    /// Starts background work inside a runtime after the outbound table has committed; once, as
    /// a reload that keeps the outbound does not start it again.
    fn start(&self) {}
    /// Stops background work; active connections follow their own reload policy.
    fn close(&self) {}

    /// Live host settings, when this outbound uses the host for dialing.
    fn host_cell(&self) -> Option<&crate::host::HostCell> {
        None
    }
}

/// What a rule-set calls once it has changed its rules.
pub type Updated = Arc<dyn Fn() + Send + Sync>;

/// Rules the route rules refer to by tag, kept apart so they can change while everything else
/// stays: a file that changes on disk, a list downloaded again.
pub trait RuleSet: Send + Sync {
    /// For the router that built it, which knows its type.
    fn as_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync>;

    /// Brings the rules up to date where that takes I/O, then keeps them so until `close`,
    /// calling `updated` after each change. Runs on a shard, and so does what it leaves running.
    fn start(self: Arc<Self>, _updated: Updated) -> BoxFuture<'static, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    /// Stops keeping the rules up to date; they stay as they are.
    fn close(&self) {}

    /// Hands over the services of the configuration that runs, the cache file among them.
    fn attach_services(&self, _services: &Services) {}
}

/// The outbounds of a configuration, for the components that open connections of their own.
pub struct Outbounds<'a> {
    pub tagged: &'a HashMap<String, Arc<dyn Outbound>>,
    /// `route.final`, or the first outbound.
    pub default: &'a Arc<dyn Outbound>,
}

/// What a component being built reaches beyond its own blocks.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    /// `route.default_mark`, which an outbound without a mark of its own dials with.
    pub default_mark: u32,
    /// The DNS of whichever configuration runs, for outbounds that look up domains.
    pub dns: &'a Arc<DnsCell>,
    /// The host's interfaces, for `auto_detect_interface` and the network strategy; `None` in a
    /// build that reads none of them, which the outbound then reports if it needs one.
    pub host: Option<&'a Arc<dyn crate::host::Host>>,
    /// The services of whichever configuration runs: the certificate store for TLS clients,
    /// and what other modules publish.
    pub services: &'a Services,
}

/// What the instance makes dialers from, for a component built with only the services, such as
/// a REALITY server reaching its handshake server.
pub struct Dialing {
    pub default_mark: u32,
    pub dns: Arc<DnsCell>,
    pub host: Arc<dyn crate::host::Host>,
}

impl Dialing {
    pub fn context<'a>(&'a self, services: &'a Services) -> Context<'a> {
        Context {
            default_mark: self.default_mark,
            dns: &self.dns,
            host: Some(&self.host),
            services,
        }
    }
}

/// The error for a type the binary cannot build: one of `implemented` left out of this build, or
/// one not written yet.
pub fn unavailable(kind: &str, type_name: &str, implemented: &[&str]) -> String {
    if implemented.contains(&type_name) {
        format!("{kind} type `{type_name}` is not built in (feature `{type_name}`)")
    } else {
        format!("{kind} type `{type_name}` is not implemented yet")
    }
}
