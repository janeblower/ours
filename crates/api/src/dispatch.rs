//! Where inbounds hand the connections they accept.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::options::ReloadPolicy;

use crate::adapter::{BoxFuture, Inbound, Outbound};
use crate::dns::Dns;
use crate::host::Host;
use crate::route::{Evaluation, RejectMethod, Rules};
use crate::session::Metadata;
use crate::stream::{PacketConn, Stream};

/// How long a packet flow lives without packets when the inbound does not say: sing-box's default
/// `udp_timeout`.
pub const UDP_TIMEOUT: Duration = Duration::from_secs(300);

/// How long a TCP connection one side has finished sending on stays open while nothing moves
/// the other way.
pub const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a client's first data is waited for before an outbound that sends its request with
/// that data is flushed without it: sing-box's `C.ReadPayloadTimeout`.
pub const PAYLOAD_TIMEOUT: Duration = Duration::from_millis(300);

/// Routes what inbounds accept to outbounds.
pub trait Dispatch: Send + Sync {
    /// Routes a stream and relays it to where it was routed.
    fn route_stream(&self, stream: Stream, metadata: Metadata);

    /// Routes a packet flow, which ends after `idle` without packets either way, or sooner if
    /// routing sets a shorter timeout.
    fn route_packet(&self, conn: Box<dyn PacketConn>, metadata: Metadata, idle: Duration);

    /// Routes a connection and connects where it was routed, handing back the stream to its
    /// origin without relaying it: a request that is answered by more than one exchange on it.
    fn connect(&self, metadata: Metadata) -> BoxFuture<'static, Result<Connected, Refused>>;

    /// Hands `stream` to the inbound `tag`, an inbound's `detour`.
    fn inject(&self, tag: &str, stream: Stream, source: SocketAddr) -> io::Result<()>;

    /// Hands the packet flow `conn` to the inbound `tag`, an inbound's `detour`.
    fn inject_packet(
        &self,
        tag: &str,
        conn: Box<dyn PacketConn>,
        source: SocketAddr,
    ) -> io::Result<()>;
}

/// Why a connection was not made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Turned down on purpose: by a rule, a module's veto or a `block` outbound.
    Rejected(RejectMethod),
    /// Its destination could not be reached.
    Failed,
}

/// A connected stream, with what it was routed by.
pub struct Connected {
    pub stream: Stream,
    pub metadata: Metadata,
    /// Kept so the connection stays counted exactly as long as the stream the caller was handed.
    pub tracked: Guard,
}

/// Where a connection is counted, told when it ends.
pub trait Release: Send + Sync {
    fn release(&self, id: usize);
}

/// Releases connection `id` when dropped.
pub struct Guard {
    owner: Arc<dyn Release>,
    id: usize,
}

impl Guard {
    pub fn new(owner: Arc<dyn Release>, id: usize) -> Guard {
        Guard { owner, id }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.owner.release(self.id);
    }
}

/// What the kernel drives a dispatcher by: the routing a configuration builds and the reload
/// that replaces it.
pub trait DispatchControl: Dispatch {
    /// Routes new connections by `routing` from now on.
    fn switch(&self, routing: Routing);

    /// Closes the live connections of the users `cut` names and those the policies of the routing
    /// say to; returns how many were closed and how many kept.
    fn settle(&self, cut: &CutUsers) -> (usize, usize);

    /// Closes the live connections of the inbound `tag`; returns how many.
    fn close_inbound(&self, tag: &str) -> usize;

    /// Closes the live connections whose user's access is revoked; returns how many.
    fn close_revoked(&self) -> usize;

    /// What a reload to `routing` would do to the live connections, without doing it: `cut` loses
    /// its users, and `closing` are the inbounds whose connections end with them.
    fn preview(
        &self,
        routing: &Routing,
        cut: &CutUsers,
        closing: &HashSet<String>,
    ) -> ConnectionImpact;

    /// The rule-set `tag` has changed its rules: closes the live connections whose rules looked
    /// at it and that the reload policies say to; returns how many were closed and how many of
    /// those it concerned were kept.
    fn rule_set_updated(&self, tag: &str) -> (usize, usize);

    /// Woken after a rule-set update, for what follows the rules outside the dispatcher.
    fn rule_sets_changed(&self) -> &Arc<tokio::sync::Notify>;
}

/// What connections are routed by.
pub struct Routing {
    pub rules: Arc<dyn Rules>,
    pub outbounds: HashMap<String, Arc<dyn Outbound>>,
    /// `route.final`, or the first outbound.
    pub default: Arc<dyn Outbound>,
    pub policies: Policies,
    pub dns: Arc<dyn Dns>,
    /// The host's interfaces and the processes behind connections, for the conditions that
    /// match on them.
    pub host: Option<Arc<dyn Host>>,
    /// The inbounds by tag, for an inbound's `detour`.
    pub inbounds: HashMap<String, Arc<dyn Inbound>>,
    /// What may refuse a connection the rules sent to an outbound.
    pub veto: Option<Arc<dyn Veto>>,
    /// `route.tcp_half_close_timeout`, else [`HALF_CLOSE_TIMEOUT`].
    pub half_close_timeout: Duration,
}

/// A module's last word on a connection the rules sent to an outbound, given to the kernel as
/// a [`Vetoes`] service.
pub trait Veto: Send + Sync {
    /// Why the connection is refused; `None` lets it through.
    fn refuse(&self, metadata: &Metadata) -> Option<String>;
}

pub struct Vetoes(pub Arc<dyn Veto>);

/// The users a reload removes or changes, by the inbound's tag and their name.
#[derive(Clone, Debug, Default)]
pub struct CutUsers(pub HashMap<String, HashSet<String>>);

impl CutUsers {
    /// Whether the connection is one of theirs. Without a name nothing tells the users of an
    /// inbound apart, so an unnamed one takes every unnamed connection of the inbound with it.
    pub fn owns(&self, metadata: &Metadata) -> bool {
        self.0
            .get(&*metadata.inbound)
            .is_some_and(|names| names.contains(metadata.user().unwrap_or_default()))
    }
}

/// Why a reload closes or moves a connection; of several reasons, the first in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Its inbound closes and carries it.
    Inbound,
    /// Its user was removed or changed.
    User,
    /// The rules refuse it now.
    Rule,
    /// It would go through another outbound, or its outbound was rebuilt.
    Outbound,
    /// The policy is `close`.
    Policy,
}

impl Why {
    pub const ALL: [Why; 5] = [
        Why::Inbound,
        Why::User,
        Why::Rule,
        Why::Outbound,
        Why::Policy,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Why::Inbound => "inbound",
            Why::User => "user",
            Why::Rule => "rule",
            Why::Outbound => "outbound",
            Why::Policy => "policy",
        }
    }
}

/// A point-in-time estimate; connections/probes/rule sets can change before commit.
#[derive(Default)]
pub struct ConnectionImpact {
    pub closed: usize,
    pub kept: usize,
    pub moved: usize,
    /// How many are closed for each reason, in the order of [`Why::ALL`].
    pub by: [usize; Why::ALL.len()],
    /// Some of the connections, those closed first.
    pub examples: Vec<ConnectionExample>,
}

/// What a reload would do to one connection.
pub struct ConnectionExample {
    pub id: usize,
    pub action: &'static str,
    /// None for one that is kept.
    pub why: Option<Why>,
    pub destination: String,
}

/// The reload policies the configuration sets: its default and those of single components.
#[derive(Clone, Debug, Default)]
pub struct Policies {
    pub default: ReloadPolicy,
    pub inbounds: HashMap<String, ReloadPolicy>,
    pub outbounds: HashMap<String, ReloadPolicy>,
}

impl Policies {
    /// Rules, then the selected leaf and its enclosing groups (inside out), then the inbound.
    pub fn resolve(
        &self,
        metadata: &Metadata,
        evaluation: &Evaluation,
        outbound: Option<&dyn Outbound>,
    ) -> ReloadPolicy {
        evaluation
            .reload
            .or_else(|| outbound.and_then(|outbound| self.outbound_policy(outbound)))
            .or_else(|| self.inbounds.get(&*metadata.inbound).copied())
            .unwrap_or(self.default)
    }

    fn outbound_policy(&self, outbound: &dyn Outbound) -> Option<ReloadPolicy> {
        outbound
            .connection_member()
            .and_then(|member| self.outbound_policy(member.as_ref()))
            .or_else(|| self.outbounds.get(outbound.tag()).copied())
    }
}
