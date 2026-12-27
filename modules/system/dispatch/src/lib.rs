//! From an accepted connection to a relay: walk the rules, sniffing where they say to, pick the
//! outbound, connect, move the data.
//!
//! Inbounds hold the dispatcher for their whole life; what it routes by is a snapshot that a
//! reload swaps. A connection keeps the outbound it was routed to; after a swap, the reload
//! policy decides which live connections to close. A rule-set updated in place is a smaller
//! reload: the policy decides for the connections whose rules looked at it.

use ours_api::lock;
use std::collections::{HashSet, VecDeque};
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use ours_api::options::ReloadPolicy;
use ours_metrics as metrics;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

use ours_api::access::Access;
use ours_api::adapter::{BoxFuture, Outbound};
pub use ours_api::dispatch::{
    Connected, ConnectionExample, ConnectionImpact, CutUsers, Dispatch, DispatchControl, Policies,
    Refused, Routing, Why,
};
use ours_api::dns::{Dns, Failure, FakeHold, FakeIp, Lookup, Resolver};
use ours_api::route::{Evaluation, RejectMethod, Rules, Sniff};
use ours_api::session::{Destination, Metadata, Network};
use ours_api::stream::{PacketConn, Prefixed, Queued, ServerStatus, Stream};
use ours_bufpool::Buf;
use ours_relay::Moved;
use ours_route_api::walk::{Decision, Step, step_limited, udp_timeout, walk};
use ours_tracker::observe::{Blame, Counters, DNS_OUTBOUND};
use ours_tracker::{Redirect, Tracked, Tracker};

pub use ours_api::dispatch::UDP_TIMEOUT;

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "dispatch",
    requires: &[],
    provides: &[ours_api::Provide::Dispatcher(|routing, services| {
        let dispatcher = Dispatcher::new(routing);
        services.insert(Arc::clone(dispatcher.tracker()));
        services.insert(Arc::clone(&dispatcher));
        dispatcher
    })],
};

/// How a dispatcher reads a routing.
trait RoutingExt {
    fn outbound(&self, decision: &Decision, metadata: &Metadata) -> Option<Arc<dyn Outbound>>;
    fn changes(
        &self,
        metadata: &Metadata,
        outbound: &Arc<dyn Outbound>,
        cut: &CutUsers,
        rule_set: Option<&str>,
    ) -> Option<Reloaded>;
}

impl RoutingExt for Routing {
    fn outbound(&self, decision: &Decision, metadata: &Metadata) -> Option<Arc<dyn Outbound>> {
        let outbound = match decision {
            Decision::Default => Some(Arc::clone(&self.default)),
            Decision::Outbound(tag) => self.outbounds.get(tag).cloned(),
            Decision::Reject(_) | Decision::HijackDns => None,
        }?;
        Some(
            outbound
                .as_group()
                .map(|group| group.resolve_group(&self.outbounds, metadata))
                .unwrap_or(outbound),
        )
    }

    /// What a reload to this routing does to a connection opened through `outbound`: the rules
    /// are walked again on what the connection's routing found out the first time, unless its user
    /// is one of `cut`, which no policy keeps. With `rule_set`, only that rule-set changed: `None`
    /// when no rule the walk passed looks at it.
    fn changes(
        &self,
        metadata: &Metadata,
        outbound: &Arc<dyn Outbound>,
        cut: &CutUsers,
        rule_set: Option<&str>,
    ) -> Option<Reloaded> {
        if cut.owns(metadata) {
            return Some(Reloaded::Closed(Why::User));
        }
        let (decision, evaluation, _) = walk(self.rules.as_ref(), metadata, None);
        if let Some(tag) = rule_set {
            // Rules before the one that decided matched as before unless they look at the
            // rule-set, so a change it made shows in the rules up to that one.
            let passed = evaluation.rule.map_or(self.rules.len(), |index| index + 1);
            if !(0..passed).any(|index| self.rules.uses_rule_set(index, tag)) {
                return None;
            }
        }
        let next = self.outbound(&decision, metadata);
        let rerouted = next.as_ref().is_some_and(|next| !same(outbound, next));
        let policy = self
            .policies
            .resolve(metadata, &evaluation, next.as_deref());
        // A flow its inbound sends to DNS never saw the rules.
        let why = if matches!(decision, Decision::Reject(_)) && !metadata.hijack_dns {
            Why::Rule
        } else if rerouted {
            Why::Outbound
        } else {
            Why::Policy
        };
        Some(match (policy, why) {
            (ReloadPolicy::Keep, _) | (ReloadPolicy::RerouteChanged, Why::Policy) => Reloaded::Kept,
            (ReloadPolicy::RerouteChanged, Why::Outbound) => {
                Reloaded::Moved(next.expect("rerouted to an outbound"))
            }
            (_, why) => Reloaded::Closed(why),
        })
    }
}

/// What a reload does to a live connection.
enum Reloaded {
    Kept,
    Closed(Why),
    /// Sent where the new routing goes instead, if it can be: a packet flow, not a stream.
    Moved(Arc<dyn Outbound>),
}

/// Whether two handles are the same outbound object: a reload keeps the object of an outbound it
/// did not rebuild.
fn same(a: &Arc<dyn Outbound>, b: &Arc<dyn Outbound>) -> bool {
    fn leaf(mut outbound: &Arc<dyn Outbound>) -> &Arc<dyn Outbound> {
        while let Some(member) = outbound.connection_member() {
            outbound = member;
        }
        outbound
    }
    Arc::ptr_eq(leaf(a), leaf(b))
}

pub struct Dispatcher {
    /// Itself, for the tasks a connection is routed and relayed in.
    me: std::sync::Weak<Dispatcher>,
    routing: ArcSwap<Routing>,
    /// Counts rule-set updates, so a connection routed during one is routed again.
    generation: AtomicUsize,
    tracker: Arc<Tracker>,
    /// Woken after a rule-set update, for what follows the rules outside the dispatcher.
    rule_sets_changed: Arc<tokio::sync::Notify>,
    unanswered: Unanswered,
}

/// Where routing sent a connection.
enum Route {
    Relay(Routed),
    /// To the DNS module, which answers its queries. Tracked like any other, so statistics see it
    /// and a reload policy closes it when it says to.
    HijackDns {
        metadata: Arc<Metadata>,
        dns: Arc<dyn Dns>,
    },
}

/// What a connection was routed to. The connection stays tracked while the task's `Tracked` lives.
struct Routed {
    metadata: Arc<Metadata>,
    outbound: Arc<dyn Outbound>,
    evaluation: Evaluation,
    /// Keeps a fake destination address with its domain until the relay ends.
    fake_hold: Option<FakeHold>,
}

/// The connection's side that sniffing reads from.
enum Input<'a> {
    Stream(&'a mut Stream),
    Packet {
        conn: &'a mut Box<dyn PacketConn>,
        queued: &'a mut VecDeque<(Buf, Destination)>,
    },
}

/// What sniffing has tried on a connection so far.
#[derive(Default)]
struct Sniffing {
    /// The sniffers of the last sniff and how it failed.
    failed: Option<(Vec<String>, ours_sniff::Error)>,
    packet: ours_sniff::PacketState,
}

impl Dispatcher {
    pub fn new(routing: Routing) -> Arc<Self> {
        Arc::new_cyclic(|me| Dispatcher {
            me: Weak::clone(me),
            routing: ArcSwap::from_pointee(routing),
            generation: AtomicUsize::new(0),
            tracker: Tracker::new(),
            rule_sets_changed: Arc::new(tokio::sync::Notify::new()),
            unanswered: Unanswered::default(),
        })
    }

    pub fn rule_sets_changed(&self) -> &Arc<tokio::sync::Notify> {
        &self.rule_sets_changed
    }

    pub fn tracker(&self) -> &Arc<Tracker> {
        &self.tracker
    }

    /// Hands `stream` to the inbound `tag`, an inbound's `detour`.
    fn inject_into(
        self: &Arc<Self>,
        tag: &str,
        stream: Stream,
        source: std::net::SocketAddr,
    ) -> std::io::Result<()> {
        let inbound = self.routing.load().inbounds.get(tag).cloned();
        match inbound {
            Some(inbound) => {
                inbound.inject(&(Arc::clone(self) as Arc<dyn Dispatch>), stream, source)
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("inbound detour not found: {tag}"),
            )),
        }
    }

    /// Hands the packet flow `conn` to the inbound `tag`, an inbound's `detour`.
    fn inject_packet_into(
        self: &Arc<Self>,
        tag: &str,
        conn: Box<dyn PacketConn>,
        source: std::net::SocketAddr,
    ) -> std::io::Result<()> {
        let inbound = self.routing.load().inbounds.get(tag).cloned();
        match inbound {
            Some(inbound) => {
                inbound.inject_packet(&(Arc::clone(self) as Arc<dyn Dispatch>), conn, source)
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("inbound detour not found: {tag}"),
            )),
        }
    }

    /// Routes new connections by `routing` from now on.
    pub fn switch(&self, routing: Routing) {
        self.routing.store(Arc::new(routing));
        if let Some(monitor) = self.tracker.monitor() {
            monitor.rerouted();
        }
    }

    /// Closes the live connections of the users `cut` names and those the policies of the routing
    /// say to; returns how many were closed and how many kept.
    pub fn settle(&self, cut: &CutUsers) -> (usize, usize) {
        let routing = self.routing.load_full();
        self.reconsider(&routing, cut, None)
    }

    /// Closes the live connections of the inbound `tag`; returns how many.
    pub fn close_inbound(&self, tag: &str) -> usize {
        self.close_all(|metadata| *metadata.inbound == *tag)
    }

    /// Closes the live connections whose user's access is revoked; returns how many.
    pub fn close_revoked(&self) -> usize {
        self.close_all(|metadata| {
            let access = metadata.learned().access.as_ref();
            access.is_some_and(Access::is_revoked)
        })
    }

    fn close_all(&self, which: impl Fn(&Metadata) -> bool) -> usize {
        let mut closed = 0;
        self.tracker.for_each(|connection| {
            if !connection.is_closing() && which(&connection.metadata) {
                self.close(connection);
                closed += 1;
            }
        });
        closed
    }

    fn close(&self, connection: &mut ours_tracker::Connection) {
        debug!("[{}] closed by reload", connection.metadata.id);
        connection.close();
        if let Some(monitor) = self.tracker.monitor() {
            monitor.update(connection.metadata.id, |s| {
                s.state = "closed".into();
                s.reason = "reload".into();
            });
        }
    }

    /// Non-mutating snapshot of the same decision a reload makes.
    pub fn preview(
        &self,
        routing: &Routing,
        cut: &CutUsers,
        closing: &HashSet<String>,
    ) -> ConnectionImpact {
        const EXAMPLES: usize = 128;
        let mut impact = ConnectionImpact::default();
        let mut others = Vec::new();
        self.tracker.for_each(|c| {
            if c.is_closing() {
                return;
            }
            let reloaded = match closing.contains(&*c.metadata.inbound) {
                true => Some(Reloaded::Closed(Why::Inbound)),
                false => routing.changes(&c.metadata, &c.outbound, cut, None),
            };
            let (action, why) = match reloaded {
                Some(Reloaded::Closed(why)) => ("close", Some(why)),
                Some(Reloaded::Moved(_)) if c.redirect.is_some() => {
                    impact.moved += 1;
                    ("reroute UDP", Some(Why::Outbound))
                }
                Some(Reloaded::Moved(_)) => ("close TCP", Some(Why::Outbound)),
                _ => {
                    impact.kept += 1;
                    ("keep", None)
                }
            };
            let closes = action.starts_with("close");
            if closes && let Some(why) = why {
                impact.closed += 1;
                impact.by[why as usize] += 1;
            }
            let examples = if closes {
                &mut impact.examples
            } else {
                &mut others
            };
            if examples.len() < EXAMPLES {
                examples.push(ConnectionExample {
                    id: c.metadata.id,
                    action,
                    why,
                    destination: c.metadata.destination.to_string(),
                });
            }
        });
        impact.examples.append(&mut others);
        impact.examples.truncate(EXAMPLES);
        impact
    }

    /// The rule-set `tag` has changed its rules: closes the live connections whose rules looked
    /// at it and that the reload policies say to; returns how many were closed and how many of
    /// those it concerned were kept.
    pub fn rule_set_updated(&self, tag: &str) -> (usize, usize) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.rule_sets_changed.notify_one();
        let routing = self.routing.load_full();
        self.reconsider(&routing, &CutUsers::default(), Some(tag))
    }

    /// Judges every connection by `routing`.
    fn reconsider(
        &self,
        routing: &Routing,
        cut: &CutUsers,
        rule_set: Option<&str>,
    ) -> (usize, usize) {
        let (mut closed, mut kept) = (0, 0);
        self.tracker.for_each(|connection| {
            // Of a routing replaced since, the reload that replaced it judges by the new one.
            if connection.is_closing() || !std::ptr::eq(&**self.routing.load(), routing) {
                return;
            }
            match routing.changes(&connection.metadata, &connection.outbound, cut, rule_set) {
                Some(Reloaded::Closed(_)) => {
                    self.close(connection);
                    closed += 1;
                }
                Some(Reloaded::Moved(outbound)) => match &connection.redirect {
                    Some(redirect) if redirect.send(Arc::clone(&outbound)) => {
                        connection.outbound = outbound;
                        kept += 1;
                    }
                    // A stream cannot be moved, and a flow whose task has gone has nothing to move.
                    _ => {
                        self.close(connection);
                        closed += 1;
                    }
                },
                Some(Reloaded::Kept) => kept += 1,
                None => {}
            }
        });
        (closed, kept)
    }

    /// Walks the rules, sniffing as they say, until an outbound is picked, then shows the
    /// connection in the tracker with it. If the routing is replaced meanwhile, walks the new one,
    /// keeping what was sniffed. `Err` says the connection is to be closed: rejected, or its
    /// outbound missing. Modelled, with [`Self::reconsider`], in formal/tla/Reload.tla.
    async fn route(
        &self,
        mut metadata: Metadata,
        mut input: Input<'_>,
        tracked: &Tracked,
    ) -> Result<Route, Refused> {
        let mut sniffing = Sniffing::default();
        let first = self.routing.load();
        translate_fake_ip(&first.dns, &mut metadata)?;
        let fake_hold = metadata
            .learned()
            .fake
            .and_then(|fake| first.dns.hold_fake_ip(fake.ip()));
        enrich(first.host.as_deref(), first.rules.as_ref(), &mut metadata);
        // The user may lose access between the inbound letting the connection in and its routing.
        let revoked = metadata.learned().access.clone();
        let revoked = || revoked.as_ref().is_some_and(Access::is_revoked);
        loop {
            if revoked() {
                debug!("[{}] connection refused: its user is gone", metadata.id);
                metrics::add("inbound_rejected", &metadata.inbound, 1);
                tracked.observe(|s| {
                    s.state = "rejected".into();
                    s.reason = "its user is gone".into();
                });
                return Err(Refused::Rejected(RejectMethod::Default));
            }
            let generation = self.generation.load(Ordering::Acquire);
            let revision = self.tracker.monitor().map(|monitor| monitor.revision());
            let routing = self.routing.load_full();
            metadata.restore_destination();
            let mut evaluation = Evaluation::default();
            let mut trace = tracked.counters().map(|_| Vec::new());
            let decision = if metadata.hijack_dns {
                Decision::HijackDns
            } else {
                loop {
                    let step = step_limited(
                        &mut evaluation,
                        routing.rules.as_ref(),
                        &mut metadata,
                        trace.as_mut(),
                        ours_tracker::observe::TRACE_LIMIT,
                    );
                    if let Some(trace) = &mut trace {
                        ours_tracker::observe::bound_trace(trace);
                    }
                    tracked.observe(|s| {
                        s.metadata = Arc::new(metadata.clone());
                        s.trace = trace.clone().unwrap_or_default();
                        s.trace_truncated = evaluation.next > s.trace.len();
                        s.revision = revision.unwrap_or_default();
                    });
                    match step {
                        Step::Done(decision) => break decision,
                        Step::Sniff(sniff) => {
                            // Boxed, so connections that are not sniffed carry no room for it.
                            let sniffed = Box::pin(sniff_with(
                                sniff,
                                &mut input,
                                &mut metadata,
                                &mut sniffing,
                            ))
                            .await;
                            if let Err(error) = sniffed {
                                tracked.observe(|s| {
                                    s.state = "error".into();
                                    s.reason = error.to_string();
                                });
                                debug!("[{}] connection closed: {error}", metadata.id);
                                metrics::add("inbound_failed", &metadata.inbound, 1);
                                return Err(Refused::Rejected(RejectMethod::Default));
                            }
                        }
                        Step::Resolve(resolver) => {
                            if let Err(error) =
                                Box::pin(resolve(routing.dns.as_ref(), resolver, &mut metadata))
                                    .await
                            {
                                tracked.observe(|s| {
                                    s.state = "error".into();
                                    s.reason = error.clone();
                                    s.blame = Failure::of(&error).map(unresolved);
                                });
                                // A name that does not exist is the client's to send, not a fault here.
                                match error.contains("NXDOMAIN") {
                                    true => info!("[{}] {error}", metadata.id),
                                    false => error!("[{}] {error}", metadata.id),
                                }
                                metrics::add("inbound_failed", &metadata.inbound, 1);
                                return Err(Refused::Failed);
                            }
                        }
                    }
                }
            };
            // The DNS answer is the outbound a reload sees, so a policy that reroutes or closes on
            // a changed outbound treats a hijacked connection as the connection it is.
            if !matches!(decision, Decision::Reject(_) | Decision::HijackDns)
                && let Some(reason) = routing
                    .veto
                    .as_ref()
                    .and_then(|veto| veto.refuse(&metadata))
            {
                debug!("[{}] connection refused: {reason}", metadata.id);
                metrics::add("inbound_rejected", &metadata.inbound, 1);
                tracked.observe(|s| {
                    s.state = "rejected".into();
                    s.reason = reason.clone();
                    let rule = reason.strip_prefix("adblock ").unwrap_or(&reason);
                    s.blame = Some(Blame::Adblock(rule.to_string()));
                });
                return Err(Refused::Rejected(RejectMethod::Default));
            }
            let outbound: Arc<dyn Outbound> = match &decision {
                Decision::Reject(method) => {
                    match evaluation.rule {
                        Some(index) => info!("[{}] rejected by rule[{index}]", metadata.id),
                        None => info!("[{}] rejected by route.final", metadata.id),
                    }
                    metrics::add("inbound_rejected", &metadata.inbound, 1);
                    tracked.observe(|s| {
                        s.state = "rejected".into();
                        s.reason = method.name().into();
                        s.blame = Some(Blame::Rule(evaluation.rule));
                    });
                    return Err(Refused::Rejected(*method));
                }
                Decision::HijackDns => Arc::new(DnsOutbound),
                _ => match routing.outbound(&decision, &metadata) {
                    Some(outbound) => outbound,
                    None => {
                        let Decision::Outbound(tag) = &decision else {
                            unreachable!("the default outbound always exists")
                        };
                        error!("[{}] outbound not found: {tag}", metadata.id);
                        tracked.observe(|s| {
                            s.state = "error".into();
                            s.reason = format!("outbound not found: {tag}");
                        });
                        metrics::add("inbound_failed", &metadata.inbound, 1);
                        return Err(Refused::Failed);
                    }
                },
            };
            let shared = Arc::new(metadata);
            let current = || {
                !revoked()
                    && std::ptr::eq(&**self.routing.load(), &*routing)
                    && self.generation.load(Ordering::Acquire) == generation
            };
            match self
                .tracker
                .routed(tracked, Arc::clone(&shared), Arc::clone(&outbound), current)
            {
                Ok(()) => {
                    tracked.observe(|s| {
                        s.metadata = Arc::clone(&shared);
                        s.state = "dialing".into();
                        s.chain.clear();
                        let mut member = &outbound;
                        s.chain.push(member.tag().to_string());
                        // The stand-in for a member has the name of its group, already there.
                        while let Some(next) = member
                            .connection_member()
                            .filter(|next| next.kind() != UNAVAILABLE)
                        {
                            s.chain.push(next.tag().to_string());
                            member = next;
                        }
                    });
                    return Ok(match decision {
                        Decision::HijackDns => Route::HijackDns {
                            metadata: shared,
                            dns: Arc::clone(&routing.dns),
                        },
                        _ => Route::Relay(Routed {
                            metadata: shared,
                            outbound,
                            evaluation,
                            fake_hold,
                        }),
                    });
                }
                Err(_) => metadata = Arc::unwrap_or_clone(shared),
            }
        }
    }

    fn relay_stream(self: &Arc<Self>, stream: Stream, metadata: Metadata) {
        log_inbound(&metadata);
        let dispatcher = Arc::clone(self);
        // The entry is made here, not after routing: the task's handle goes into it, so a
        // connection owns no stop handle of its own.
        let tracked = self.tracker.register(Arc::new(metadata.clone()), None);
        let registration = tracked.registration();
        let task = ours_api::task::spawn(ours_api::panic::isolate(async move {
            let mut stream = stream;
            let id = metadata.id;
            // A task keeps room for the largest state it passes through for its whole life;
            // boxed, what routing and sniffing hold is freed once routed.
            let routed =
                Box::pin(dispatcher.route(metadata, Input::Stream(&mut stream), &tracked)).await;
            let Routed {
                metadata,
                outbound,
                evaluation: Evaluation { rule, .. },
                fake_hold: _fake_hold,
            } = match routed {
                Ok(Route::Relay(routed)) => routed,
                Ok(Route::HijackDns { metadata, dns }) => {
                    return hijack_stream(stream, &metadata, dns.as_ref(), tracked).await;
                }
                Err(Refused::Rejected(method)) => return reject_stream(id, stream, method),
                Err(Refused::Failed) => return reject_stream(id, stream, RejectMethod::Default),
            };
            let remote = match connect(&metadata, outbound.as_ref()).await {
                Ok(remote) => remote,
                Err(error) => {
                    tracked.observe(|s| {
                        s.state = "failed".into();
                        s.reason = error.to_string();
                        s.blame = blame(&metadata, outbound.as_ref(), rule, &error);
                    });
                    debug!("[{id}] connection closed: the outbound did not open");
                    return close_unanswered(stream);
                }
            };
            tracked.observe(|s| s.state = "active".into());
            let half_close = dispatcher.routing.load().half_close_timeout;
            let ended =
                ours_relay::relay_stream_ended(stream, remote, tracked.counters(), half_close)
                    .await;
            count_bytes(&metadata, outbound.as_ref(), ended.up, ended.down);
            match &ended.error {
                None => debug!(
                    "[{id}] connection closed: {} bytes up, {} bytes down",
                    ended.up, ended.down
                ),
                Some(error) => {
                    tracked.observe(|s| {
                        s.state = "error".into();
                        s.reason = error.to_string();
                    });
                    debug!("[{id}] connection closed: {error}");
                }
            }
            let closed = ended.outbound_hung_up || ended.error.is_some();
            if let Some(hint) = server_hint(
                &metadata,
                outbound.as_ref(),
                ended.down,
                closed,
                ended.error.as_ref(),
            ) {
                hint.show(&tracked, outbound.as_ref());
                hint.log();
            }
        }));
        registration.attach(task.abort_handle());
    }

    /// Routes a connection and connects where it was routed, handing back the stream to its
    /// origin without relaying it: a request that is answered by more than one exchange on it.
    /// The connection is tracked for as long as the stream lives.
    async fn connect_routed(self: Arc<Self>, metadata: Metadata) -> Result<Connected, Refused> {
        log_inbound(&metadata);
        let tracked = self.tracker.register(Arc::new(metadata.clone()), None);
        let mut empty = Stream::Boxed(Box::new(tokio::io::empty()));
        let routed = Box::pin(self.route(metadata, Input::Stream(&mut empty), &tracked)).await?;
        let Routed {
            metadata,
            outbound,
            evaluation: Evaluation { rule, .. },
            ..
        } = match routed {
            Route::Relay(routed) => routed,
            Route::HijackDns { .. } => return Err(Refused::Rejected(RejectMethod::Default)),
        };
        let remote = connect(&metadata, outbound.as_ref())
            .await
            .map_err(|error| {
                tracked.observe(|s| {
                    s.state = "failed".into();
                    s.reason = error.to_string();
                    s.blame = blame(&metadata, outbound.as_ref(), rule, &error);
                });
                match dialing(outbound.as_ref()).kind() {
                    "block" => Refused::Rejected(RejectMethod::Default),
                    _ => Refused::Failed,
                }
            })?;
        tracked.observe(|s| {
            s.state = "active".into();
            s.reason = "no counters".into();
        });
        let remote = Closable::new(remote, &tracked);
        Ok(Connected {
            stream: Stream::Boxed(Box::new(remote)),
            metadata: Arc::unwrap_or_clone(metadata),
            tracked: tracked.into_guard(),
        })
    }

    /// Routes a packet flow, which ends after `idle` without packets either way, or sooner if
    /// routing sets a shorter timeout.
    fn relay_packet(
        self: &Arc<Self>,
        conn: Box<dyn PacketConn>,
        metadata: Metadata,
        idle: Duration,
    ) {
        log_inbound(&metadata);
        let dispatcher = Arc::clone(self);
        let (redirect, moved) = Redirect::channel();
        let tracked = self
            .tracker
            .register(Arc::new(metadata.clone()), Some(redirect));
        let registration = tracked.registration();
        let task = ours_api::task::spawn(ours_api::panic::isolate(async move {
            let mut conn = conn;
            let mut queued = VecDeque::new();
            let id = metadata.id;
            let input = Input::Packet {
                conn: &mut conn,
                queued: &mut queued,
            };
            let routed = Box::pin(dispatcher.route(metadata, input, &tracked)).await;
            let (metadata, outbound, evaluation, _fake_hold) = match routed {
                Ok(Route::Relay(routed)) => (
                    routed.metadata,
                    routed.outbound,
                    routed.evaluation,
                    routed.fake_hold,
                ),
                Ok(Route::HijackDns { metadata, dns }) => {
                    return hijack_packet(conn, queued, &metadata, dns, idle, tracked).await;
                }
                Err(Refused::Rejected(RejectMethod::Reply)) => {
                    return unsupported_reply(id, "UDP");
                }
                Err(_) => return debug!("[{id}] packet connection closed: rejected"),
            };
            let conn: Box<dyn PacketConn> = if queued.is_empty() {
                conn
            } else {
                Box::new(Queued::new(queued, conn))
            };
            let conn = match translated(&metadata) {
                Some(translation) => Box::new(Translated {
                    inner: conn,
                    translation,
                }),
                None => conn,
            };
            let idle = udp_timeout(&evaluation, &metadata).map_or(idle, |routed| routed.min(idle));
            log_outbound(&metadata, outbound.as_ref());
            let connected =
                tokio::time::timeout(CONNECT_TIMEOUT, outbound.connect_packet(&metadata))
                    .await
                    .unwrap_or_else(|_| Err(timed_out()));
            let remote = match connected {
                Ok(remote) => remote,
                Err(error) => {
                    tracked.observe(|s| {
                        s.state = "failed".into();
                        s.reason = error.to_string();
                        s.blame = blame(&metadata, outbound.as_ref(), evaluation.rule, &error);
                    });
                    return log_error(&metadata, outbound.as_ref(), &error);
                }
            };
            let member = dialing(outbound.as_ref());
            let conn: Box<dyn PacketConn> = match member.server() {
                Some(_) => Box::new(Answering {
                    inner: conn,
                    first: Some((Arc::clone(&dispatcher), member.tag().to_owned())),
                }),
                None => conn,
            };
            let moved = Moved::new(outbound, remote, moved, Arc::clone(&metadata));
            tracked.observe(|s| s.state = "active".into());
            let ended = ours_relay::relay_packet_ended(conn, moved, idle, tracked.counters()).await;
            match &ended.error {
                None => debug!("[{id}] packet connection closed"),
                Some(error) => {
                    if !ended.inbound_ended {
                        tracked.observe(|s| {
                            s.state = "error".into();
                            s.reason = error.to_string();
                        });
                    }
                    debug!("[{id}] packet connection closed: {error}");
                }
            }
            let outbound = ended.outbound.as_ref();
            count_bytes(&metadata, outbound, ended.up, ended.down);
            match server_hint(
                &metadata,
                outbound,
                ended.down,
                ended.outbound_failed,
                ended.error.as_ref(),
            ) {
                Some(hint) => {
                    hint.show(&tracked, outbound);
                    hint.log();
                }
                None if ended.error.is_none() => {
                    if let Some(warning) = dispatcher.unanswered.ended(
                        &metadata,
                        outbound,
                        ended.down,
                        idle,
                        Instant::now(),
                    ) {
                        let hint = Hint::Unanswered(warning);
                        hint.show(&tracked, outbound);
                        hint.log();
                    }
                }
                None => {}
            }
        }));
        registration.attach(task.abort_handle());
    }
}

impl DispatchControl for Dispatcher {
    fn switch(&self, routing: Routing) {
        Dispatcher::switch(self, routing);
    }

    fn settle(&self, cut: &CutUsers) -> (usize, usize) {
        Dispatcher::settle(self, cut)
    }

    fn close_inbound(&self, tag: &str) -> usize {
        Dispatcher::close_inbound(self, tag)
    }

    fn close_revoked(&self) -> usize {
        Dispatcher::close_revoked(self)
    }

    fn preview(
        &self,
        routing: &Routing,
        cut: &CutUsers,
        closing: &HashSet<String>,
    ) -> ConnectionImpact {
        Dispatcher::preview(self, routing, cut, closing)
    }

    fn rule_set_updated(&self, tag: &str) -> (usize, usize) {
        Dispatcher::rule_set_updated(self, tag)
    }

    fn rule_sets_changed(&self) -> &Arc<tokio::sync::Notify> {
        &self.rule_sets_changed
    }
}

impl Dispatch for Dispatcher {
    fn route_stream(&self, stream: Stream, metadata: Metadata) {
        if let Some(me) = self.me.upgrade() {
            me.relay_stream(stream, metadata);
        }
    }

    fn route_packet(&self, conn: Box<dyn PacketConn>, metadata: Metadata, idle: Duration) {
        if let Some(me) = self.me.upgrade() {
            me.relay_packet(conn, metadata, idle);
        }
    }

    fn connect(&self, metadata: Metadata) -> BoxFuture<'static, Result<Connected, Refused>> {
        let me = self.me.upgrade();
        Box::pin(async move {
            match me {
                Some(me) => me.connect_routed(metadata).await,
                None => Err(Refused::Rejected(RejectMethod::Default)),
            }
        })
    }

    fn inject(
        &self,
        tag: &str,
        stream: Stream,
        source: std::net::SocketAddr,
    ) -> std::io::Result<()> {
        match self.me.upgrade() {
            Some(me) => me.inject_into(tag, stream, source),
            None => Err(std::io::Error::other("the dispatcher is gone")),
        }
    }

    fn inject_packet(
        &self,
        tag: &str,
        conn: Box<dyn PacketConn>,
        source: std::net::SocketAddr,
    ) -> std::io::Result<()> {
        match self.me.upgrade() {
            Some(me) => me.inject_packet_into(tag, conn, source),
            None => Err(std::io::Error::other("the dispatcher is gone")),
        }
    }
}

/// The outbound a DNS-hijacked connection records: not one a configuration names, so a policy that
/// looks at the outbound a connection went through sees a hijacked one as its own kind.
struct DnsOutbound;

impl Outbound for DnsOutbound {
    fn kind(&self) -> &'static str {
        "dns"
    }

    fn tag(&self) -> &str {
        DNS_OUTBOUND
    }

    fn connect_stream<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Stream>> {
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(std::io::ErrorKind::Unsupported.into()) })
    }
}

/// Fills in what the rules match on and the inbound could not know, asking the host only for what
/// a rule needs: a lookup of the process behind every connection would cost more than the rules
/// save.
fn enrich(host: Option<&dyn ours_api::host::Host>, rules: &dyn Rules, metadata: &mut Metadata) {
    let Some(host) = host else { return };
    let needs = rules.needs(metadata);
    if needs.process && metadata.learned().process.is_none() {
        // sing-box looks a process up only for a connection from the host itself: one from
        // outside has no process, and a lookup would answer nothing anyway.
        if is_local_source(host, metadata.source.ip()) {
            let destination = match &metadata.destination {
                Destination::Socket(addr) => Some(*addr),
                Destination::Domain(..) => None,
            };
            match host.process(metadata.network, metadata.source, destination) {
                Ok(Some(process)) => {
                    tracing::debug!(
                        "[{}] found process path: {}",
                        metadata.id,
                        process.paths.join(", ")
                    );
                    metadata.learn().process = Some(Arc::new(process));
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::debug!("[{}] failed to search process: {error}", metadata.id)
                }
            }
        }
    }
    if needs.neighbour && metadata.learned().source_mac.is_none() {
        match host.neighbour(metadata.source.ip()) {
            Ok(Some(neighbour)) => {
                let hostname = neighbour.hostname.clone();
                let learned = metadata.learn();
                learned.source_mac = neighbour.mac;
                learned.source_hostname = hostname.clone().map(Into::into);
                log_neighbour(metadata.id, neighbour.mac, hostname.as_deref());
            }
            Ok(None) => {}
            Err(error) => tracing::debug!("[{}] failed to search neighbour: {error}", metadata.id),
        }
    }
    if needs.network_type && metadata.learned().network_type.is_none() {
        match host.default_interface_type() {
            Ok(kind) => metadata.learn().network_type = kind,
            Err(error) => tracing::debug!(
                "[{}] failed to read the default interface: {error}",
                metadata.id
            ),
        }
    }
}

fn log_neighbour(id: usize, mac: Option<[u8; 6]>, hostname: Option<&str>) {
    match (mac, hostname) {
        (Some(mac), Some(hostname)) => tracing::debug!(
            "[{id}] found neighbor: {}, hostname: {hostname}",
            format_mac(mac)
        ),
        (Some(mac), None) => tracing::debug!("[{id}] found neighbor: {}", format_mac(mac)),
        (None, Some(hostname)) => tracing::debug!("[{id}] found neighbor hostname: {hostname}"),
        (None, None) => {}
    }
}

/// A MAC address as sing-box prints it.
fn format_mac(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Whether a source address is one of the host's own, as sing-box looks a process up only then.
fn is_local_source(host: &dyn ours_api::host::Host, address: std::net::IpAddr) -> bool {
    if address.is_loopback() {
        return true;
    }
    host.is_own_address(address)
}

/// Takes a fake destination address for the domain it was given out for (sing-box's
/// `found fakeip domain`), or, with `reverse_mapping`, learns the domain a real one was last
/// answered for. A fake address nobody was given closes the connection.
fn translate_fake_ip(dns: &Arc<dyn Dns>, metadata: &mut Metadata) -> Result<(), Refused> {
    let Destination::Socket(addr) = metadata.destination else {
        return Ok(());
    };
    if metadata.learned().fake.is_some() {
        return Ok(());
    }
    match dns.fake_ip(addr.ip()) {
        FakeIp::Domain(domain) => {
            debug!("[{}] found fakeip domain: {domain}", metadata.id);
            metadata.learn().fake = Some(addr);
            metadata.destination = Destination::Domain(domain.into(), addr.port());
        }
        FakeIp::Missing => {
            error!(
                "[{}] missing fakeip record, keep fake addresses across restarts with `cache: {{store: [fakeip]}}`",
                metadata.id
            );
            return Err(Refused::Failed);
        }
        FakeIp::Real if metadata.domain().is_none() => {
            if let Some(domain) = dns.reverse(addr.ip()) {
                debug!("[{}] found reserve mapped domain: {domain}", metadata.id);
                metadata.learn().domain = Some(domain.into());
                metadata.learn().reverse = Some(addr.ip());
            }
        }
        FakeIp::Real => {}
    }
    Ok(())
}

/// Runs a `resolve` action: looks the destination domain up for the rules after it.
async fn resolve(
    dns: &dyn Dns,
    resolver: &Resolver,
    metadata: &mut Metadata,
) -> Result<(), String> {
    let Destination::Domain(domain, _) = &metadata.destination else {
        return Ok(());
    };
    let domain = Arc::clone(domain);
    let lookup = Lookup {
        id: metadata.id,
        metadata: Some(metadata),
        outbound: None,
        resolver: Some(resolver),
    };
    let addresses = dns.lookup(&domain, lookup).await?;
    let joined: Vec<String> = addresses.iter().map(ToString::to_string).collect();
    debug!("[{}] resolved [{}]", metadata.id, joined.join(" "));
    metadata.learn().resolved = addresses;
    Ok(())
}

/// sing-box's `C.DNSTimeout`: how long a hijacked connection may go without a query.
const DNS_TIMEOUT: Duration = Duration::from_secs(10);
/// How many queries of one packet flow are answered at a time.
const MAX_ASKING: usize = 64;
/// How often an idle flow looks whether its last queries were answered.
const ASKING_CHECK: Duration = Duration::from_millis(500);

/// How many of the names a DNS flow asked for its record shows.
const SHOWN_QUERIES: usize = 8;

/// What a DNS flow shows of itself while it runs.
struct Asked<'a> {
    tracked: &'a Tracked,
    /// `None` when nobody looks.
    counters: Option<Arc<Counters>>,
    up: u64,
    down: u64,
    /// The names asked for last, the newest first.
    names: VecDeque<String>,
}

impl<'a> Asked<'a> {
    fn new(tracked: &'a Tracked) -> Asked<'a> {
        Asked {
            counters: tracked.counters(),
            tracked,
            up: 0,
            down: 0,
            names: VecDeque::new(),
        }
    }

    fn query(&mut self, query: &[u8]) {
        let Some(counters) = &self.counters else {
            return;
        };
        let first = self.up == 0;
        self.up += query.len() as u64;
        counters.set(self.up, self.down);
        let name = ours_dns_wire::Message::parse(query)
            .ok()
            .and_then(|message| Some(message.questions.first()?.name.domain()));
        let new = name.filter(|name| self.names.front() != Some(name));
        if !first && new.is_none() {
            return;
        }
        if let Some(name) = new {
            self.names.retain(|known| *known != name);
            self.names.truncate(SHOWN_QUERIES - 1);
            self.names.push_front(name);
        }
        self.tracked.observe(|s| {
            s.state = "active".into();
            s.queries = self.names.iter().cloned().collect();
        });
    }

    fn answer(&mut self, answer: &[u8]) {
        self.down += answer.len() as u64;
        if let Some(counters) = &self.counters {
            counters.set(self.up, self.down);
        }
    }

    /// The flow ends because a query failed; one a rule drops is no failure.
    fn failed(&self, error: &str) {
        self.tracked.observe(|s| {
            s.reason = error.to_string();
            if error != "rejected" {
                s.state = "error".into();
                s.blame = Failure::of(error).map(unresolved);
            }
        });
    }
}

/// Answers the queries of a stream, framed by length, in turn, until it ends or a query
/// fails.
async fn hijack_stream(mut stream: Stream, metadata: &Metadata, dns: &dyn Dns, tracked: Tracked) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let id = metadata.id;
    let mut asked = Asked::new(&tracked);
    let result: Result<(), String> = async {
        loop {
            let length = match tokio::time::timeout(DNS_TIMEOUT, stream.read_u16()).await {
                Ok(Ok(0)) => return Err("dns: format error".to_string()),
                Ok(Ok(length)) => usize::from(length),
                Ok(Err(_)) | Err(_) => return Ok(()),
            };
            let mut query = vec![0; length];
            // A client that announced a length and sent less, or reads no answer, is let go.
            let timed_out = |_| "dns: client timed out".to_string();
            tokio::time::timeout(DNS_TIMEOUT, stream.read_exact(&mut query))
                .await
                .map_err(timed_out)?
                .map_err(|error| error.to_string())?;
            asked.query(&query);
            let response = dns.exchange(&query, metadata, false).await?;
            let length =
                u16::try_from(response.len()).map_err(|_| "response too large".to_string())?;
            let answer = [&length.to_be_bytes()[..], &response].concat();
            tokio::time::timeout(DNS_TIMEOUT, stream.write_all(&answer))
                .await
                .map_err(timed_out)?
                .map_err(|error| error.to_string())?;
            asked.answer(&response);
        }
    }
    .await;
    match result {
        Ok(()) => debug!("[{id}] connection closed"),
        Err(error) => {
            asked.failed(&error);
            debug!("[{id}] connection closed: {error}");
        }
    }
}

/// A stream handed to an inbound that relays it itself (`Dispatch::connect`): no task of the
/// dispatcher runs it, so a reload that closes the connection aborts a stand-in task, and the
/// stream fails from then on.
struct Closable {
    stream: Stream,
    closed: tokio::sync::oneshot::Receiver<()>,
    /// Ends the stand-in with the stream.
    _alive: tokio::sync::oneshot::Sender<()>,
}

impl Closable {
    fn new(stream: Stream, tracked: &Tracked) -> Closable {
        let (closing, closed) = tokio::sync::oneshot::channel();
        let (alive, gone) = tokio::sync::oneshot::channel::<()>();
        let stand_in = ours_api::task::spawn(async move {
            let _closing = closing;
            let _ = gone.await;
        });
        tracked.registration().attach(stand_in.abort_handle());
        Closable {
            stream,
            closed,
            _alive: alive,
        }
    }

    fn check(&mut self, cx: &mut std::task::Context<'_>) -> std::io::Result<()> {
        match std::pin::Pin::new(&mut self.closed).poll(cx) {
            std::task::Poll::Ready(_) => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "closed by reload",
            )),
            std::task::Poll::Pending => Ok(()),
        }
    }
}

impl tokio::io::AsyncRead for Closable {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.check(cx)?;
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Closable {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.check(cx)?;
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Answers the queries of a packet flow, each as soon as it is in, until the flow goes idle
/// or a query fails.
async fn hijack_packet(
    mut conn: Box<dyn PacketConn>,
    mut queued: VecDeque<(Buf, Destination)>,
    metadata: &Metadata,
    dns: Arc<dyn Dns>,
    idle: Duration,
    tracked: Tracked,
) {
    let id = metadata.id;
    let idle = idle.min(DNS_TIMEOUT);
    let (answer, mut answers) =
        tokio::sync::mpsc::unbounded_channel::<Result<(Vec<u8>, Destination), String>>();
    let mut deadline = Instant::now() + idle;
    let mut asking: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut asked = Asked::new(&tracked);
    let failure = loop {
        let next = match queued.pop_front() {
            Some(packet) => Some(Ok(packet)),
            None => tokio::select! {
                received = poll_fn(|cx| conn.poll_recv(cx)) => Some(received),
                answered = answers.recv() => match answered.expect("the sender is held here") {
                    Ok((response, destination)) => {
                        deadline = Instant::now() + idle;
                        if poll_fn(|cx| conn.poll_send_ready(cx)).await.is_ok() {
                            asked.answer(&response);
                            let mut packet = ours_bufpool::packet_buf(response.len());
                            if packet.extend_from_slice(&response).is_ok() {
                                let _ = conn.send(packet, &destination);
                            }
                        }
                        None
                    }
                    Err(error) => {
                        asked.failed(&error);
                        break Some(error);
                    }
                },
                () = tokio::time::sleep_until(deadline) => {
                    // The upstream has as long to answer as the client to ask: ending first would
                    // leave its failure untold.
                    if asking.iter().all(tokio::task::JoinHandle::is_finished) {
                        break None;
                    }
                    deadline = Instant::now() + ASKING_CHECK;
                    None
                }
            },
        };
        let Some(received) = next else { continue };
        let (packet, destination) = match received {
            Ok(received) => received,
            Err(error) => break Some(error.to_string()),
        };
        deadline = Instant::now() + idle;
        asked.query(&packet);
        // A client that asks faster than DNS answers loses the queries past the limit, as on a
        // full socket buffer, rather than piling up tasks.
        asking.retain(|task| !task.is_finished());
        if asking.len() >= MAX_ASKING {
            debug!("[{id}] dropped a DNS query: {MAX_ASKING} are being answered");
            continue;
        }
        let (dns, metadata, answer) = (Arc::clone(&dns), metadata.clone(), answer.clone());
        asking.push(ours_api::task::spawn_isolated(async move {
            let result = dns
                .exchange(&packet, &metadata, true)
                .await
                .map(|response| (response, destination));
            let _ = answer.send(result);
        }));
    };
    asking.iter().for_each(tokio::task::JoinHandle::abort);
    match failure {
        None => debug!("[{id}] packet connection closed"),
        Some(error) => debug!("[{id}] packet connection closed: {error}"),
    }
}

/// For a packet flow whose destination routing changed (a fake address taken for its domain,
/// an override), where the client sends to and where answers must seem to come from, against
/// where they go.
fn translated(metadata: &Metadata) -> Option<Translation> {
    let (seen, fake) = match metadata.learned().fake {
        Some(fake) => (Destination::Socket(fake), true),
        None => (metadata.inbound_destination().clone(), false),
    };
    let translates = matches!(seen, Destination::Socket(_)) && seen != metadata.destination;
    translates.then(|| Translation {
        seen,
        routed: metadata.destination.clone(),
        fake,
        direct: HashSet::new(),
    })
}

/// Packets to the destination the client saw go to the routed one, and packets from there come
/// back as from where it sent them. Behind a fake address, as sing-box's `fakeIPNATPacketConn`:
/// any port of the fake address is the domain's, and every answer comes from the fake address,
/// since an outbound may name its source by the real address, unless it is one the client sent
/// to itself.
struct Translation {
    seen: Destination,
    routed: Destination,
    fake: bool,
    direct: HashSet<IpAddr>,
}

impl Translation {
    fn inward(&mut self, destination: Destination) -> Destination {
        if destination == self.seen {
            return self.routed.clone();
        }
        if !self.fake {
            return destination;
        }
        let Destination::Socket(addr) = destination else {
            return destination;
        };
        if Some(addr.ip()) == socket_ip(&self.seen) {
            return match &self.routed {
                Destination::Socket(routed) => {
                    Destination::Socket(SocketAddr::new(routed.ip(), addr.port()))
                }
                Destination::Domain(domain, _) => {
                    Destination::Domain(Arc::clone(domain), addr.port())
                }
            };
        }
        self.direct.insert(addr.ip());
        destination
    }

    fn outward(&self, destination: &Destination) -> Destination {
        if *destination == self.routed {
            return self.seen.clone();
        }
        match (self.fake, destination, socket_ip(&self.seen)) {
            (true, Destination::Socket(addr), _) if self.direct.contains(&addr.ip()) => {
                destination.clone()
            }
            (true, _, Some(fake)) => Destination::Socket(SocketAddr::new(fake, destination.port())),
            _ => destination.clone(),
        }
    }
}

fn socket_ip(destination: &Destination) -> Option<IpAddr> {
    match destination {
        Destination::Socket(addr) => Some(addr.ip()),
        Destination::Domain(..) => None,
    }
}

/// The client's side of a flow whose destination routing changed.
struct Translated {
    inner: Box<dyn PacketConn>,
    translation: Translation,
}

impl PacketConn for Translated {
    fn enable_batching(&mut self) {
        self.inner.enable_batching();
    }
    fn poll_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<(Buf, Destination)>> {
        let (packet, destination) = std::task::ready!(self.inner.poll_recv(cx))?;
        std::task::Poll::Ready(Ok((packet, self.translation.inward(destination))))
    }

    fn poll_send_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.poll_send_ready(cx)
    }

    fn poll_flush(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.poll_flush(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> std::io::Result<()> {
        let destination = self.translation.outward(destination);
        self.inner.send(packet, &destination)
    }
}

/// The client's side of a flow through a proxy server, telling [`Unanswered`] of the first reply
/// as it comes, so that a flow still open counts as answered.
struct Answering {
    inner: Box<dyn PacketConn>,
    first: Option<(Arc<Dispatcher>, String)>,
}

impl PacketConn for Answering {
    fn enable_batching(&mut self) {
        self.inner.enable_batching();
    }
    fn poll_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<(Buf, Destination)>> {
        self.inner.poll_recv(cx)
    }

    fn poll_send_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.poll_send_ready(cx)
    }

    fn poll_flush(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.poll_flush(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> std::io::Result<()> {
        if let Some((dispatcher, tag)) = self.first.take() {
            dispatcher.unanswered.answered(&tag, Instant::now());
        }
        self.inner.send(packet, destination)
    }
}

/// Logs a `reply` the network cannot take: the first at error, as a configuration problem, the
/// rest at debug, as many as clients open.
fn unsupported_reply(id: usize, network: &str) {
    static LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if LOGGED.swap(true, Ordering::Relaxed) {
        debug!("[{id}] reject method `reply` is not supported for {network} connections");
    } else {
        error!(
            "[{id}] reject method `reply` is not supported for {network} connections (logged once; the rest at debug)"
        );
    }
}

/// Closes a stream the way sing-box closes one it will not relay: with a reset.
fn reject_stream(id: usize, stream: Stream, method: RejectMethod) {
    if method == RejectMethod::Reply {
        unsupported_reply(id, "TCP");
    } else {
        debug!("[{id}] connection closed: rejected");
    }
    // A reset answers with RST; a drop leaves without one, which is as close to not answering as
    // a connection the inbound already accepted gets.
    if method != RejectMethod::Drop {
        close_unanswered(stream);
    }
}

fn close_unanswered(stream: Stream) {
    if let Stream::Tcp(tcp) = &stream {
        let _ = ours_net_sys::reset_on_close(tcp);
    }
}

/// Runs a `sniff` action, as sing-box's `actionSniff`: skipped for server-first ports, once a
/// protocol is known, for sniffers of the other network, and after the same sniffers failed.
/// `Err` only for a packet flow that failed while reading.
async fn sniff_with(
    sniff: &Sniff,
    input: &mut Input<'_>,
    metadata: &mut Metadata,
    sniffing: &mut Sniffing,
) -> std::io::Result<()> {
    if ours_sniff::skip(metadata.destination.port()) {
        debug!(
            "[{}] sniff skipped due to port considered as server-first",
            metadata.id
        );
        return Ok(());
    }
    if metadata.protocol().is_some() {
        debug!("[{}] duplicate sniff skipped", metadata.id);
        return Ok(());
    }
    let selected = sniff
        .selected
        .downcast_ref::<ours_sniff::Selected>()
        .expect("the router builds sniff actions with ours_sniff::Selected");
    let wrong_network = match input {
        Input::Stream(_) => selected.stream.is_empty() && !selected.packet.is_empty(),
        Input::Packet { .. } => selected.packet.is_empty() && !selected.stream.is_empty(),
    };
    if wrong_network {
        return Ok(());
    }
    if let Some((names, error)) = &sniffing.failed
        && *names == sniff.names
        && *error != ours_sniff::Error::NeedMoreData
    {
        debug!(
            "[{}] packet sniff skipped due to previous error: {error}",
            metadata.id
        );
        return Ok(());
    }
    let timeout = sniff.timeout.unwrap_or(Sniff::DEFAULT_TIMEOUT);
    let mut sniffed = ours_sniff::Sniffed::default();
    let result = match input {
        Input::Stream(stream) => {
            let sniffers = match selected.stream.as_slice() {
                [] => ours_sniff::STREAM_DEFAULT,
                named => named,
            };
            Ok(sniff_stream(stream, sniffers, timeout, &mut sniffed).await)
        }
        Input::Packet { conn, queued } => {
            let more = matches!(&sniffing.failed, Some((names, ours_sniff::Error::NeedMoreData)) if *names == sniff.names);
            let sniffers = match selected.packet.as_slice() {
                [] => ours_sniff::PACKET_DEFAULT,
                named => named,
            };
            sniff_packets(
                conn,
                queued,
                sniffers,
                more,
                timeout,
                &mut sniffing.packet,
                &mut sniffed,
            )
            .await
        }
    };
    if let Some(protocol) = sniffed.protocol {
        let learned = metadata.learn();
        learned.protocol = Some(protocol);
        learned.domain = sniffed.domain.map(Arc::from);
        learned.client = sniffed.client.map(Arc::from);
    }
    match result? {
        Some(error) => sniffing.failed = Some((sniff.names.clone(), error)),
        None => {
            sniffing.failed = None;
            log_sniffed(metadata);
        }
    }
    Ok(())
}

fn log_sniffed(metadata: &Metadata) {
    let kind = if metadata.network == Network::Udp {
        "sniffed packet protocol"
    } else {
        "sniffed protocol"
    };
    let protocol = metadata.protocol().unwrap_or_default();
    match (metadata.domain(), metadata.client()) {
        (Some(domain), Some(client)) => debug!(
            "[{}] {kind}: {protocol}, domain: {domain}, client: {client}",
            metadata.id
        ),
        (Some(domain), None) => debug!("[{}] {kind}: {protocol}, domain: {domain}", metadata.id),
        (None, Some(client)) if metadata.network == Network::Udp => {
            debug!("[{}] {kind}: {protocol}, client: {client}", metadata.id)
        }
        _ => debug!("[{}] {kind}: {protocol}", metadata.id),
    }
}

/// The most of a stream sniffing looks at.
const SNIFF_LIMIT: usize = 16 * 1024;

/// Sniffs what a stream has sent within `timeout`; returns the error it ended with, if any.
/// A plain TCP connection is only peeked at, so its data stays in the socket for splice; other
/// streams are read and the data put back in front of them.
async fn sniff_stream(
    stream: &mut Stream,
    sniffers: &[ours_sniff::Sniffer],
    timeout: Duration,
    sniffed: &mut ours_sniff::Sniffed,
) -> Option<ours_sniff::Error> {
    let deadline = Instant::now() + timeout;
    let peek = matches!(stream, Stream::Tcp(_));
    let mut data = if peek {
        let mut data = ours_bufpool::take_initialized(SNIFF_LIMIT);
        data.resize(SNIFF_LIMIT, 0);
        data
    } else {
        vec![0; SNIFF_LIMIT]
    };
    let mut seen = 0;
    let mut last = None;
    let result = loop {
        let read = match stream {
            Stream::Tcp(tcp) => peek_more(tcp, &mut data, seen, deadline).await,
            Stream::Spliced(spliced) => read_more(spliced, &mut data, seen, deadline).await,
            Stream::Boxed(boxed) => read_more(boxed, &mut data, seen, deadline).await,
        };
        match read {
            Ok(n) => seen = n,
            // As sing-box: a stream that sends nothing in time fails sniffing outright, one that
            // stops short ends with what the sniffers said last.
            Err(error) => {
                break last.or_else(|| {
                    Some(ours_sniff::Error::Invalid(format!("read payload: {error}")))
                });
            }
        }
        match ours_sniff::stream(&data[..seen], sniffers, sniffed) {
            Ok(()) => break None,
            Err(ours_sniff::Error::NeedMoreData) if seen < data.len() => {
                last = Some(ours_sniff::Error::NeedMoreData)
            }
            Err(error) => break Some(error),
        }
    };
    if peek {
        drop(ours_bufpool::recycle_vec(data));
    } else if seen > 0 {
        data.truncate(seen);
        match stream {
            Stream::Boxed(boxed) => {
                let inner = std::mem::replace(boxed, Box::new(tokio::io::empty()));
                *boxed = Box::new(Prefixed::new(data, Stream::Boxed(inner)));
            }
            Stream::Spliced(spliced) => spliced.put_back(data),
            Stream::Tcp(_) => {}
        }
    }
    result
}

/// Waits until a TCP connection holds more than `seen` bytes, by peeking; returns how many.
async fn peek_more(
    tcp: &tokio::net::TcpStream,
    data: &mut [u8],
    seen: usize,
    deadline: Instant,
) -> std::io::Result<usize> {
    // Peeking leaves the socket readable, so readiness alone cannot tell new data from old:
    // with the low-water mark above what was seen, the kernel signals only more, or the end.
    let _low_water = if seen > 0 {
        ours_net_sys::set_receive_low_water(tcp, seen + 1)?;
        Some(LowWater(tcp))
    } else {
        None
    };
    tokio::time::timeout_at(deadline, async {
        loop {
            let ready = tcp.ready(tokio::io::Interest::READABLE).await?;
            // A wakeup after the peek bumps readiness past what `try_io` clears, so none is lost.
            let peeked = tcp.try_io(tokio::io::Interest::READABLE, || {
                let n = ours_net_sys::peek_now(tcp, data)?;
                if n == seen && n > 0 && !ready.is_read_closed() {
                    return Err(std::io::ErrorKind::WouldBlock.into());
                }
                Ok(n)
            });
            match peeked {
                Ok(n) if n > seen => return Ok(n),
                Ok(_) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
    })
    .await
    .map_err(|_| std::io::ErrorKind::TimedOut)?
}

/// Puts the low-water mark back for the relay, however the wait for more data ends.
struct LowWater<'a>(&'a tokio::net::TcpStream);

impl Drop for LowWater<'_> {
    fn drop(&mut self) {
        let _ = ours_net_sys::set_receive_low_water(self.0, 1);
    }
}

async fn read_more(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    data: &mut [u8],
    seen: usize,
    deadline: Instant,
) -> std::io::Result<usize> {
    use tokio::io::AsyncReadExt;
    let n = tokio::time::timeout_at(deadline, stream.read(&mut data[seen..]))
        .await
        .map_err(|_| std::io::ErrorKind::TimedOut)??;
    if n == 0 {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok(seen + n)
}

/// Sniffs a packet flow: the packets sniffing already took from it first, then new ones while a
/// sniffer needs more (a QUIC ClientHello over several packets) or until `timeout`. Returns the
/// error sniffing ended with; `Err` if reading failed other than by timing out.
async fn sniff_packets(
    conn: &mut Box<dyn PacketConn>,
    queued: &mut VecDeque<(Buf, Destination)>,
    sniffers: &[ours_sniff::Sniffer],
    mut quic_more: bool,
    timeout: Duration,
    state: &mut ours_sniff::PacketState,
    sniffed: &mut ours_sniff::Sniffed,
) -> std::io::Result<Option<ours_sniff::Error>> {
    let mut sniff = |packet: &[u8], quic_more: bool| {
        let sniffers = if quic_more {
            &[ours_sniff::Sniffer::Quic][..]
        } else {
            sniffers
        };
        ours_sniff::packet(packet, sniffers, state, sniffed).err()
    };
    let mut error = None;
    for (packet, _) in queued.iter() {
        error = sniff(packet, quic_more);
        if error != Some(ours_sniff::Error::NeedMoreData) {
            return Ok(error);
        }
        quic_more = true;
    }
    loop {
        let Ok(received) = tokio::time::timeout(timeout, poll_fn(|cx| conn.poll_recv(cx))).await
        else {
            return Ok(error);
        };
        let (packet, destination) = received?;
        error = sniff(&packet, quic_more);
        queued.push_back((packet, destination));
        if error != Some(ours_sniff::Error::NeedMoreData) {
            return Ok(error);
        }
        quic_more = true;
    }
}

fn connection_kind(metadata: &Metadata) -> &'static str {
    match metadata.network {
        Network::Tcp => "connection",
        Network::Udp => "packet connection",
    }
}

/// How long an outbound may take to open a connection, its own handshake with a proxy included:
/// a proxy that accepts and stays silent must not hold the inbound connection forever.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// The kind of what a group without a usable member gives a connection.
const UNAVAILABLE: &str = "unavailable";

fn timed_out() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "the outbound did not open in time",
    )
}

/// Connects where `metadata` was routed to, logging it. `Err` says why the outbound could not.
async fn connect(metadata: &Metadata, outbound: &dyn Outbound) -> std::io::Result<Stream> {
    log_outbound(metadata, outbound);
    let connected = tokio::time::timeout(CONNECT_TIMEOUT, outbound.connect_stream(metadata))
        .await
        .unwrap_or_else(|_| Err(timed_out()));
    connected.inspect_err(|error| log_error(metadata, outbound, error))
}

/// Who kept the connection from opening: `rule` is the one that sent it to `outbound`. `None`
/// when the error alone says it, such as a name that does not exist.
fn blame(
    metadata: &Metadata,
    outbound: &dyn Outbound,
    rule: Option<usize>,
    error: &std::io::Error,
) -> Option<Blame> {
    let member = dialing(outbound);
    let tag = member.tag().to_string();
    let text = error.to_string();
    match member.kind() {
        "block" => return Some(Blame::Rule(rule)),
        UNAVAILABLE => return Some(Blame::Group(tag)),
        _ => {}
    }
    if member.server().is_none() && text.contains("lookup ") {
        return Failure::of(&text).map(unresolved);
    }
    Some(if member.kind() == "direct" {
        Blame::Site {
            address: metadata.destination.to_string(),
            tag,
        }
    } else {
        Blame::Server {
            address: member.server().map(ToString::to_string),
            tag,
        }
    })
}

fn unresolved(failure: Failure<'_>) -> Blame {
    Blame::Dns {
        upstream: failure.upstream.to_string(),
        rule: failure.rule,
    }
}

fn log_inbound(metadata: &Metadata) {
    let kind = connection_kind(metadata);
    // The user is on the line with the id, so a user's connections can be followed by it.
    let user = match metadata.learned().user.as_deref() {
        Some(user) if !user.is_empty() => format!("[{user}] "),
        _ => String::new(),
    };
    info!(
        "[{}] inbound/{}[{}]: {user}inbound {kind} from {} to {}",
        metadata.id, metadata.inbound_type, metadata.inbound, metadata.source, metadata.destination
    );
    metrics::add("inbound", &metadata.inbound, 1);
    if let Some(user) = metadata
        .learned()
        .user
        .as_deref()
        .filter(|user| !user.is_empty())
    {
        metrics::add("user", user, 1);
    }
}

/// Counts the bytes a connection moved, once it closed.
fn count_bytes(metadata: &Metadata, outbound: &dyn Outbound, up: u64, down: u64) {
    if !metrics::enabled() {
        return;
    }
    metrics::add("inbound_up", &metadata.inbound, up);
    metrics::add("inbound_down", &metadata.inbound, down);
    metrics::add("outbound_up", outbound.tag(), up);
    metrics::add("outbound_down", outbound.tag(), down);
    let exit = dialing(outbound).tag();
    metrics::add("exit_up", exit, up);
    metrics::add("exit_down", exit, down);
    if let Some(user) = metadata
        .learned()
        .user
        .as_deref()
        .filter(|user| !user.is_empty())
    {
        metrics::add("user_up", user, up);
        metrics::add("user_down", user, down);
    }
}

fn log_outbound(metadata: &Metadata, outbound: &dyn Outbound) {
    let kind = connection_kind(metadata);
    info!(
        "[{}] outbound/{}[{}]: outbound {kind} to {}",
        metadata.id,
        outbound.kind(),
        outbound.tag(),
        metadata.destination
    );
    metrics::add("outbound", outbound.tag(), 1);
    metrics::add("exit", dialing(outbound).tag(), 1);
}

fn log_error(metadata: &Metadata, outbound: &dyn Outbound, error: &std::io::Error) {
    metrics::add("outbound_failed", outbound.tag(), 1);
    metrics::add("exit_failed", dialing(outbound).tag(), 1);
    match destination_failed(outbound, error) {
        true => info!("{}", open_error(metadata, outbound, error)),
        false => error!("{}", open_error(metadata, outbound, error)),
    }
}

/// Whether a connection failed at the destination the client chose rather than at the outbound:
/// it went straight there, and the destination refused or could not be reached. That is the
/// client's business; an outbound that fails to reach its own server is not.
fn destination_failed(outbound: &dyn Outbound, error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    dialing(outbound).server().is_none()
        && matches!(
            error.kind(),
            ErrorKind::ConnectionRefused
                | ErrorKind::ConnectionReset
                | ErrorKind::TimedOut
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkUnreachable
        )
}

fn open_error(metadata: &Metadata, outbound: &dyn Outbound, error: &std::io::Error) -> String {
    format!(
        "[{}] outbound/{}[{}]: open connection to {}{}: {error}",
        metadata.id,
        outbound.kind(),
        outbound.tag(),
        metadata.destination,
        via(outbound)
    )
}

/// The outbound a group hands its connections to, through any groups in between.
fn dialing(outbound: &dyn Outbound) -> &dyn Outbound {
    let mut member = outbound;
    while let Some(next) = member.connection_member() {
        member = next.as_ref();
    }
    member
}

/// ` via ...`: the proxy server a connection through `outbound` goes to, and the group's member
/// that does, so that a failure there is not taken for the destination's.
fn via(outbound: &dyn Outbound) -> String {
    let member = dialing(outbound);
    let own = std::ptr::addr_eq(member, outbound);
    match (member.server(), own) {
        (Some(server), true) => format!(" via server {server}"),
        (Some(server), false) => {
            format!(" via {}[{}] server {server}", member.kind(), member.tag())
        }
        (None, false) => format!(" via {}[{}]", member.kind(), member.tag()),
        (None, true) => String::new(),
    }
}

/// What the end of a connection tells about the proxy server it went through.
#[derive(Debug, PartialEq)]
enum Hint {
    /// The server failed it with a status of its transport.
    Failed(String),
    /// The server closed it without a byte back.
    Unanswered(String),
}

impl Hint {
    /// Tells it in the record of the connection too. An unanswered one is a warning: the server may
    /// have closed it because the destination did.
    fn show(&self, tracked: &Tracked, outbound: &dyn Outbound) {
        tracked.observe(|s| {
            let member = dialing(outbound);
            s.blame = Some(Blame::Server {
                address: member.server().map(ToString::to_string),
                tag: member.tag().to_string(),
            });
            if matches!(self, Hint::Unanswered(_)) {
                s.warning = Some("key");
            }
        });
    }

    fn log(self) {
        match self {
            Hint::Failed(message) => error!("{message}"),
            Hint::Unanswered(message) => warn!("{message}"),
        }
    }
}

/// Go `net/http`'s answer to a request it cannot parse: what a server that refused the client
/// sends back when a web server, or its imitation, takes the refused connection over.
const WEB_SERVER_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request";

/// A status the proxy server failed a connection with, whenever it came, or a connection it ended
/// without sending a byte back: servers may not answer a client they do not accept, so this is
/// how a wrong password, key or transport shows here. `closed` is whether the server's side
/// closed or failed first.
fn server_hint(
    metadata: &Metadata,
    outbound: &dyn Outbound,
    down: u64,
    closed: bool,
    error: Option<&std::io::Error>,
) -> Option<Hint> {
    let member = dialing(outbound);
    member.server()?;
    let connection = format!(
        "[{}] outbound/{}[{}]: {} to {}{}",
        metadata.id,
        outbound.kind(),
        outbound.tag(),
        connection_kind(metadata),
        metadata.destination,
        via(outbound)
    );
    if let Some(error) = error.filter(|error| ServerStatus::is_in(error)) {
        return Some(Hint::Failed(format!("{connection} failed: {error}")));
    }
    if member.accepted_on_open() || !closed {
        return None;
    }
    if down == WEB_SERVER_400.len() as u64 && metadata.network == Network::Tcp {
        return Some(Hint::Unanswered(format!(
            "{connection}: got a web server's HTTP 400: wrong credentials or not a {} server",
            outbound.kind()
        )));
    }
    if down != 0 {
        return None;
    }
    let cause = error.map(|error| format!(" ({error})")).unwrap_or_default();
    Some(Hint::Unanswered(format!(
        "{connection} closed before any reply{cause}: check the credentials (password, UUID, key), the transport and TLS settings, or whether the server reaches the destination"
    )))
}

/// How long one report of unanswered packet flows through an outbound stands for the next ones.
const UNANSWERED_EVERY: Duration = Duration::from_secs(600);

/// Packet flows through proxy servers that went idle without a reply. A server that drops what
/// it cannot decrypt (Shadowsocks with a wrong key) shows only that way, and so does a
/// destination that never answers, which is common for UDP. So a flow is reported only while no
/// flow through the same outbound has been answered for [`UNANSWERED_EVERY`], and once in that
/// time.
#[derive(Default)]
struct Unanswered(std::sync::Mutex<std::collections::HashMap<String, Seen>>);

#[derive(Default)]
struct Seen {
    answered: Option<Instant>,
    reported: Option<Instant>,
}

impl Unanswered {
    fn answered(&self, tag: &str, now: Instant) {
        let mut seen = lock(&self.0);
        seen.entry(tag.to_owned()).or_default().answered = Some(now);
    }

    /// Takes in a packet flow through `outbound` that ended idle after `down` bytes back; the
    /// warning to log, if it is one to report.
    fn ended(
        &self,
        metadata: &Metadata,
        outbound: &dyn Outbound,
        down: u64,
        idle: Duration,
        now: Instant,
    ) -> Option<String> {
        let member = dialing(outbound);
        member.server()?;
        if member.accepted_on_open() {
            return None;
        }
        if down != 0 {
            self.answered(member.tag(), now);
            return None;
        }
        let mut seen = lock(&self.0);
        let seen = seen.entry(member.tag().to_owned()).or_default();
        let lately = |at: Option<Instant>| {
            at.is_some_and(|at| now.saturating_duration_since(at) < UNANSWERED_EVERY)
        };
        if lately(seen.answered) || lately(seen.reported) {
            return None;
        }
        seen.reported = Some(now);
        Some(format!(
            "[{}] outbound/{}[{}]: packet connection to {}{} got no reply in {idle:?}, and none through this outbound has lately: check the credentials (password, key), the transport, or whether the server relays UDP",
            metadata.id,
            outbound.kind(),
            outbound.tag(),
            metadata.destination,
            via(outbound)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::session::{Destination, Metadata, Network};

    /// What the client of a rejected connection reads: the end of the stream, or the error.
    async fn rejected_with(method: RejectMethod) -> std::io::Result<usize> {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        reject_stream(0, Stream::Tcp(server), method);
        client.read(&mut [0; 16]).await
    }

    #[test]
    fn answers_behind_a_fake_address_come_from_it() {
        let fake: SocketAddr = "198.18.0.3:443".parse().unwrap();
        let socket = |addr: &str| Destination::Socket(addr.parse().unwrap());
        let domain = |port| Destination::Domain("example.com".into(), port);
        let mut translation = Translation {
            seen: Destination::Socket(fake),
            routed: domain(443),
            fake: true,
            direct: HashSet::new(),
        };
        assert_eq!(translation.inward(socket("198.18.0.3:443")), domain(443));
        assert_eq!(
            translation.inward(socket("198.18.0.3:8443")),
            domain(8443),
            "another port of the fake address"
        );
        assert_eq!(
            translation.inward(socket("192.0.2.9:53")),
            socket("192.0.2.9:53")
        );
        assert_eq!(translation.outward(&domain(443)), socket("198.18.0.3:443"));
        assert_eq!(
            translation.outward(&socket("203.0.113.10:443")),
            socket("198.18.0.3:443"),
            "named by the real address"
        );
        assert_eq!(
            translation.outward(&domain(8443)),
            socket("198.18.0.3:8443")
        );
        assert_eq!(
            translation.outward(&socket("192.0.2.9:53")),
            socket("192.0.2.9:53"),
            "sent to directly"
        );

        let mut overridden = Translation {
            seen: socket("192.0.2.1:53"),
            routed: socket("192.0.2.2:53"),
            fake: false,
            direct: HashSet::new(),
        };
        assert_eq!(
            overridden.inward(socket("192.0.2.1:53")),
            socket("192.0.2.2:53")
        );
        assert_eq!(
            overridden.outward(&socket("192.0.2.2:53")),
            socket("192.0.2.1:53")
        );
        assert_eq!(
            overridden.outward(&socket("192.0.2.3:53")),
            socket("192.0.2.3:53")
        );
    }

    /// A reset answers with RST; a drop closes without one.
    async fn sniffing_pair() -> (tokio::net::TcpStream, Stream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, Stream::Tcp(server))
    }

    fn low_water(stream: &Stream) -> usize {
        let Stream::Tcp(tcp) = stream else {
            unreachable!()
        };
        ours_net_sys::receive_low_water(tcp).unwrap()
    }

    const PARTIAL: &[u8] = b"GET / HTTP/1.1\r\n";

    /// More data wakes the sniffer at once, and the relay then reads all of it.
    #[tokio::test]
    async fn sniffing_waits_for_more_data_and_leaves_it_in_the_socket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, mut stream) = sniffing_pair().await;
        client.write_all(PARTIAL).await.unwrap();
        let rest = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            client
                .write_all(b"Host: example.com\r\n\r\n")
                .await
                .unwrap();
        };
        let mut sniffed = ours_sniff::Sniffed::default();
        let (error, ()) = tokio::join!(
            sniff_stream(
                &mut stream,
                &[ours_sniff::Sniffer::Http],
                Duration::from_secs(5),
                &mut sniffed
            ),
            rest
        );
        assert_eq!(
            (error, sniffed.domain.as_deref()),
            (None, Some("example.com"))
        );
        assert_eq!(low_water(&stream), 1);
        let Stream::Tcp(tcp) = &mut stream else {
            unreachable!()
        };
        let mut all = vec![0; 64];
        let n = tcp.read(&mut all).await.unwrap();
        assert_eq!(&all[..n], b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    }

    /// A client that sends part of a request and closes ends sniffing at its FIN, not at the
    /// timeout.
    #[tokio::test]
    async fn sniffing_ends_at_a_fin_after_partial_data() {
        use tokio::io::AsyncWriteExt;
        let (mut client, mut stream) = sniffing_pair().await;
        client.write_all(PARTIAL).await.unwrap();
        let started = Instant::now();
        let mut sniffed = ours_sniff::Sniffed::default();
        let sniff = sniff_stream(
            &mut stream,
            &[ours_sniff::Sniffer::Http],
            Duration::from_secs(5),
            &mut sniffed,
        );
        let (error, ()) = tokio::join!(sniff, async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            client.shutdown().await.unwrap();
        });
        assert_eq!(error, Some(ours_sniff::Error::NeedMoreData));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "ended after {:?}",
            started.elapsed()
        );
        assert_eq!(low_water(&stream), 1);
    }

    /// Sniffing that times out or is cancelled leaves the socket as the relay needs it: the
    /// low-water mark back at one, and the data it holds readable.
    #[tokio::test]
    async fn sniffing_that_stops_waiting_leaves_the_data_readable() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for cancelled in [false, true] {
            let (mut client, mut stream) = sniffing_pair().await;
            client.write_all(PARTIAL).await.unwrap();
            let mut sniffed = ours_sniff::Sniffed::default();
            let sniff = sniff_stream(
                &mut stream,
                &[ours_sniff::Sniffer::Http],
                Duration::from_millis(if cancelled { 5000 } else { 100 }),
                &mut sniffed,
            );
            let ended = tokio::time::timeout(Duration::from_millis(200), sniff).await;
            assert_eq!(
                ended.is_err(),
                cancelled,
                "cancelled={cancelled}: {ended:?}"
            );
            assert_eq!(low_water(&stream), 1, "cancelled={cancelled}");
            let Stream::Tcp(tcp) = &mut stream else {
                unreachable!()
            };
            let mut all = vec![0; 64];
            let n = tokio::time::timeout(Duration::from_secs(1), tcp.read(&mut all))
                .await
                .unwrap_or_else(|_| panic!("cancelled={cancelled}: the data is not readable"))
                .unwrap();
            assert_eq!(&all[..n], PARTIAL, "cancelled={cancelled}");
        }
    }

    #[tokio::test]
    async fn a_reset_resets_and_a_drop_closes() {
        assert_eq!(
            rejected_with(RejectMethod::Default)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::ConnectionReset
        );
        assert_eq!(rejected_with(RejectMethod::Drop).await.unwrap(), 0);
    }
    use std::any::Any;
    use std::net::IpAddr;

    struct Pool;
    impl Dns for Pool {
        fn as_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
            self
        }
        fn lookup<'a>(
            &'a self,
            _: &'a str,
            _: Lookup<'a>,
        ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
            Box::pin(async { Err("unused".into()) })
        }
        fn exchange<'a>(
            &'a self,
            _: &'a [u8],
            _: &'a Metadata,
            _: bool,
        ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            Box::pin(async { Err("unused".into()) })
        }
        fn fake_ip(&self, ip: IpAddr) -> FakeIp {
            match ip.to_string().as_str() {
                "198.18.0.5" => FakeIp::Domain("claude.ai".into()),
                "198.18.0.9" => FakeIp::Missing,
                _ => FakeIp::Real,
            }
        }
        fn reverse(&self, ip: IpAddr) -> Option<String> {
            (ip.to_string() == "203.0.113.7").then(|| "known.example".into())
        }
    }

    fn connect(destination: &str) -> (Metadata, Result<(), Refused>) {
        let dns: Arc<dyn Dns> = Arc::new(Pool);
        let mut metadata = Metadata::new(
            "transparent".into(),
            "tproxy",
            Network::Tcp,
            "192.0.2.1:1000".parse().unwrap(),
            Destination::Socket(destination.parse().unwrap()),
        );
        let result = translate_fake_ip(&dns, &mut metadata);
        (metadata, result)
    }

    #[test]
    fn a_fake_address_is_recorded_with_its_domain() {
        let (metadata, result) = connect("198.18.0.5:443");
        assert!(result.is_ok());
        assert_eq!(
            metadata.learned().fake,
            Some("198.18.0.5:443".parse().unwrap())
        );
        assert_eq!(metadata.learned().reverse, None);
        assert_eq!(metadata.destination.to_string(), "claude.ai:443");
    }

    #[test]
    fn a_reverse_mapped_domain_records_the_real_address() {
        let (metadata, result) = connect("203.0.113.7:443");
        assert!(result.is_ok());
        assert_eq!(metadata.learned().fake, None);
        assert_eq!(
            metadata.learned().reverse,
            Some("203.0.113.7".parse().unwrap())
        );
        assert_eq!(metadata.domain(), Some("known.example"));
    }

    #[test]
    fn an_unknown_fake_address_is_rejected_unrecorded() {
        let (metadata, result) = connect("198.18.0.9:443");
        assert!(result.is_err());
        assert_eq!(metadata.learned().fake, None);
    }
}

#[cfg(test)]
mod fake_hold_tests {
    use super::*;
    use std::any::Any;
    use std::net::IpAddr;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    struct NoRules;
    impl Rules for NoRules {
        fn len(&self) -> usize {
            0
        }
        fn matches(&self, _: usize, _: &Metadata, _: Option<&mut String>) -> bool {
            unreachable!()
        }
        fn action(&self, _: usize) -> &ours_api::route::Action {
            unreachable!()
        }
        fn describe(&self, _: usize) -> &str {
            unreachable!()
        }
    }

    struct Held(Arc<AtomicUsize>);
    impl Drop for Held {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    struct Pool(Arc<AtomicUsize>);
    impl Dns for Pool {
        fn as_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
            self
        }
        fn lookup<'a>(
            &'a self,
            _: &'a str,
            _: Lookup<'a>,
        ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
            Box::pin(async { Err("unused".into()) })
        }
        fn exchange<'a>(
            &'a self,
            _: &'a [u8],
            _: &'a Metadata,
            _: bool,
        ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            Box::pin(async { Err("unused".into()) })
        }
        fn fake_ip(&self, _: IpAddr) -> FakeIp {
            FakeIp::Domain("claude.ai".into())
        }
        fn hold_fake_ip(&self, _: IpAddr) -> Option<FakeHold> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Some(Box::new(Held(Arc::clone(&self.0))))
        }
    }

    struct Far(Mutex<Option<DuplexStream>>);
    impl Outbound for Far {
        fn kind(&self) -> &'static str {
            "far"
        }
        fn tag(&self) -> &str {
            "far"
        }
        fn connect_stream<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, std::io::Result<Stream>> {
            let stream = lock(&self.0).take().expect("one connection");
            Box::pin(async move { Ok(Stream::Boxed(Box::new(stream))) })
        }
        fn connect_packet<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn a_relayed_flow_holds_its_fake_address_until_it_ends() {
        let held = Arc::new(AtomicUsize::new(0));
        let (near, mut far) = tokio::io::duplex(64);
        let dispatcher = Dispatcher::new(Routing {
            rules: Arc::new(NoRules),
            outbounds: Default::default(),
            default: Arc::new(Far(Mutex::new(Some(near)))),
            policies: Default::default(),
            dns: Arc::new(Pool(Arc::clone(&held))),
            host: None,
            inbounds: Default::default(),
            veto: None,
            half_close_timeout: ours_api::dispatch::HALF_CLOSE_TIMEOUT,
        });
        let (mut client, inbound) = tokio::io::duplex(64);
        let metadata = Metadata::new(
            "in".into(),
            "tproxy",
            Network::Tcp,
            "192.0.2.1:1000".parse().unwrap(),
            Destination::Socket("198.18.0.5:443".parse().unwrap()),
        );
        dispatcher.route_stream(Stream::Boxed(Box::new(inbound)), metadata);
        client.write_all(b"x").await.unwrap();
        let mut byte = [0u8; 1];
        far.read_exact(&mut byte).await.unwrap();
        assert_eq!(held.load(Ordering::SeqCst), 1, "while the relay runs");
        drop(client);
        drop(far);
        tokio::time::timeout(Duration::from_secs(5), async {
            while held.load(Ordering::SeqCst) != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the hold is released once the relay ends");
    }

    struct Silent;
    impl Outbound for Silent {
        fn kind(&self) -> &'static str {
            "silent"
        }
        fn tag(&self) -> &str {
            "silent"
        }
        fn connect_stream<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, std::io::Result<Stream>> {
            Box::pin(std::future::pending())
        }
        fn connect_packet<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
            Box::pin(std::future::pending())
        }
    }

    /// An inbound flow that never sends, and tells when it is let go.
    struct Watched(Arc<AtomicUsize>);
    impl PacketConn for Watched {
        fn poll_recv(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<(Buf, Destination)>> {
            std::task::Poll::Pending
        }
        fn poll_send_ready(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn send(&mut self, _: Buf, _: &Destination) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Drop for Watched {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_packet_outbound_that_never_opens_is_given_up() {
        let dispatcher = Dispatcher::new(Routing {
            rules: Arc::new(NoRules),
            outbounds: Default::default(),
            default: Arc::new(Silent),
            policies: Default::default(),
            dns: Arc::new(Pool(Arc::new(AtomicUsize::new(0)))),
            host: None,
            inbounds: Default::default(),
            veto: None,
            half_close_timeout: ours_api::dispatch::HALF_CLOSE_TIMEOUT,
        });
        let metadata = Metadata::new(
            "in".into(),
            "tproxy",
            Network::Udp,
            "192.0.2.1:1000".parse().unwrap(),
            Destination::Socket("203.0.113.7:443".parse().unwrap()),
        );
        let dropped = Arc::new(AtomicUsize::new(0));
        let idle = Duration::from_secs(24 * 60 * 60);
        dispatcher.route_packet(Box::new(Watched(Arc::clone(&dropped))), metadata, idle);
        tokio::time::sleep(CONNECT_TIMEOUT / 2).await;
        assert_eq!(dropped.load(Ordering::SeqCst), 0, "held while it opens");
        tokio::time::sleep(CONNECT_TIMEOUT).await;
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            1,
            "the inbound flow is let go once the outbound did not open in time"
        );
    }

    /// A flow whose client is done with it at once, as the end of a SOCKS association tells.
    struct Left;
    impl PacketConn for Left {
        fn poll_recv(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<(Buf, Destination)>> {
            std::task::Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()))
        }
        fn poll_send_ready(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn send(&mut self, _: Buf, _: &Destination) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Open;
    impl Outbound for Open {
        fn kind(&self) -> &'static str {
            "open"
        }
        fn tag(&self) -> &str {
            "open"
        }
        fn connect_stream<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, std::io::Result<Stream>> {
            unreachable!()
        }
        fn connect_packet<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
            Box::pin(async {
                Ok(Box::new(Watched(Arc::new(AtomicUsize::new(0)))) as Box<dyn PacketConn>)
            })
        }
    }

    #[tokio::test]
    async fn a_packet_flow_its_client_ends_is_no_failure() {
        for hijack_dns in [false, true] {
            let dispatcher = Dispatcher::new(Routing {
                rules: Arc::new(NoRules),
                outbounds: Default::default(),
                default: Arc::new(Open),
                policies: Default::default(),
                dns: Arc::new(Pool(Arc::new(AtomicUsize::new(0)))),
                host: None,
                inbounds: Default::default(),
                veto: None,
                half_close_timeout: ours_api::dispatch::HALF_CLOSE_TIMEOUT,
            });
            let monitor = dispatcher.tracker().enable_monitor();
            let mut metadata = Metadata::new(
                "in".into(),
                "socks",
                Network::Udp,
                "192.0.2.1:1000".parse().unwrap(),
                Destination::Socket("203.0.113.7:53".parse().unwrap()),
            );
            metadata.hijack_dns = hijack_dns;
            dispatcher.route_packet(Box::new(Left), metadata, Duration::from_secs(60));
            let ended = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(sample) = monitor.snapshot().into_iter().find(|s| s.closed) {
                        return (sample.state, sample.reason);
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the flow ends");
            assert_eq!(
                ended,
                ("closed".to_string(), String::new()),
                "hijack_dns: {hijack_dns}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_outbound_that_never_opens_is_given_up() {
        let dispatcher = Dispatcher::new(Routing {
            rules: Arc::new(NoRules),
            outbounds: Default::default(),
            default: Arc::new(Silent),
            policies: Default::default(),
            dns: Arc::new(Pool(Arc::new(AtomicUsize::new(0)))),
            host: None,
            inbounds: Default::default(),
            veto: None,
            half_close_timeout: ours_api::dispatch::HALF_CLOSE_TIMEOUT,
        });
        let (mut client, inbound) = tokio::io::duplex(64);
        let metadata = Metadata::new(
            "in".into(),
            "tproxy",
            Network::Tcp,
            "192.0.2.1:1000".parse().unwrap(),
            Destination::Socket("203.0.113.7:443".parse().unwrap()),
        );
        let started = Instant::now();
        dispatcher.route_stream(Stream::Boxed(Box::new(inbound)), metadata);
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(2 * CONNECT_TIMEOUT, client.read(&mut byte))
            .await
            .expect("the inbound connection is not left open");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "the inbound connection is closed, got {read:?}"
        );
        assert!(
            started.elapsed() >= CONNECT_TIMEOUT,
            "closed after {:?}, before the deadline",
            started.elapsed()
        );
    }

    struct Named {
        kind: &'static str,
        tag: &'static str,
        server: Option<Destination>,
        member: Option<Arc<dyn Outbound>>,
    }

    impl Outbound for Named {
        fn kind(&self) -> &'static str {
            self.kind
        }
        fn tag(&self) -> &str {
            self.tag
        }
        fn server(&self) -> Option<&Destination> {
            self.server.as_ref()
        }
        fn connection_member(&self) -> Option<&Arc<dyn Outbound>> {
            self.member.as_ref()
        }
        fn accepted_on_open(&self) -> bool {
            self.kind == "socks"
        }
        fn connect_stream<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, std::io::Result<Stream>> {
            unreachable!()
        }
        fn connect_packet<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
            unreachable!()
        }
    }

    fn named(
        kind: &'static str,
        tag: &'static str,
        server: Option<&str>,
        member: Option<Arc<dyn Outbound>>,
    ) -> Arc<dyn Outbound> {
        Arc::new(Named {
            kind,
            tag,
            server: server.map(|server| Destination::Socket(server.parse().unwrap())),
            member,
        })
    }

    fn to_site() -> Metadata {
        let mut metadata = Metadata::new(
            "in".into(),
            "socks",
            Network::Tcp,
            "127.0.0.1:1000".parse().unwrap(),
            Destination::Domain("site.example".into(), 443),
        );
        metadata.id = 7;
        metadata
    }

    struct Refusing;
    impl Outbound for Refusing {
        fn kind(&self) -> &'static str {
            "direct"
        }
        fn tag(&self) -> &str {
            "direct"
        }
        fn connect_stream<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, std::io::Result<Stream>> {
            Box::pin(async { Err(std::io::ErrorKind::ConnectionRefused.into()) })
        }
        fn connect_packet<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn an_outbound_that_did_not_open_is_shown_failed_with_why() {
        let dispatcher = Dispatcher::new(Routing {
            rules: Arc::new(NoRules),
            outbounds: Default::default(),
            default: Arc::new(Refusing),
            policies: Default::default(),
            dns: Arc::new(Pool(Arc::new(AtomicUsize::new(0)))),
            host: None,
            inbounds: Default::default(),
            veto: None,
            half_close_timeout: ours_api::dispatch::HALF_CLOSE_TIMEOUT,
        });
        let monitor = dispatcher.tracker().enable_monitor();
        let (_client, inbound) = tokio::io::duplex(64);
        let metadata = Metadata::new(
            "in".into(),
            "tproxy",
            Network::Tcp,
            "192.0.2.1:1000".parse().unwrap(),
            Destination::Socket("192.0.2.9:443".parse().unwrap()),
        );
        dispatcher.route_stream(Stream::Boxed(Box::new(inbound)), metadata);
        let shown = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(sample) = monitor
                    .snapshot()
                    .into_iter()
                    .find(|s| s.state != "routing" && !s.state.is_empty())
                {
                    return (sample.state.clone(), sample.reason);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the connection is recorded");
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused).to_string();
        assert_eq!(shown, ("failed".to_string(), refused));
    }

    /// Access lost after the inbound let the connection in: it is refused before any outbound
    /// is asked, whatever carries it.
    #[tokio::test]
    async fn a_connection_of_a_user_who_is_gone_is_refused() {
        for (network, revoked) in [
            (Network::Tcp, false),
            (Network::Tcp, true),
            (Network::Udp, false),
            (Network::Udp, true),
        ] {
            let dispatcher = Dispatcher::new(Routing {
                rules: Arc::new(NoRules),
                outbounds: Default::default(),
                default: Arc::new(Silent),
                policies: Default::default(),
                dns: Arc::new(Pool(Arc::new(AtomicUsize::new(0)))),
                host: None,
                inbounds: Default::default(),
                veto: None,
                half_close_timeout: ours_api::dispatch::HALF_CLOSE_TIMEOUT,
            });
            let monitor = dispatcher.tracker().enable_monitor();
            let mut metadata = to_site();
            metadata.network = network;
            let access = Access::default();
            metadata.set_user(Some("alice".into()), access.clone());
            if revoked {
                access.revoke();
            }
            let (_client, inbound) = tokio::io::duplex(64);
            match network {
                Network::Tcp => {
                    dispatcher.route_stream(Stream::Boxed(Box::new(inbound)), metadata);
                }
                _ => dispatcher.route_packet(
                    Box::new(Watched(Arc::default())),
                    metadata,
                    Duration::from_secs(60),
                ),
            }
            let shown = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(sample) = monitor.snapshot().into_iter().find(|s| match revoked {
                        true => s.closed,
                        false => !s.chain.is_empty(),
                    }) {
                        return (sample.state, sample.reason);
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the connection is decided");
            let gone = shown == ("rejected".to_string(), "its user is gone".to_string());
            assert_eq!(gone, revoked, "{network:?}: {shown:?}");
        }
    }

    #[test]
    fn a_destination_that_refuses_is_not_an_error_of_the_outbound() {
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        let direct = named("direct", "direct", None, None);
        assert!(destination_failed(direct.as_ref(), &refused));
        let proxy = named("trojan", "proxy", Some("203.0.113.5:443"), None);
        assert!(!destination_failed(proxy.as_ref(), &refused));
        let group = named("selector", "auto", None, Some(proxy));
        assert!(!destination_failed(group.as_ref(), &refused));
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(!destination_failed(direct.as_ref(), &denied));
    }

    #[test]
    fn a_failed_open_names_the_proxy_server_apart_from_the_destination() {
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        let proxy = named("trojan", "proxy", Some("203.0.113.5:443"), None);
        assert_eq!(
            open_error(&to_site(), proxy.as_ref(), &refused),
            format!(
                "[7] outbound/trojan[proxy]: open connection to site.example:443 via server 203.0.113.5:443: {refused}"
            )
        );
        let direct = named("direct", "direct", None, None);
        assert_eq!(
            open_error(&to_site(), direct.as_ref(), &refused),
            format!("[7] outbound/direct[direct]: open connection to site.example:443: {refused}")
        );
        let group = named(
            "selector",
            "auto",
            None,
            Some(named("urltest", "fast", None, Some(proxy))),
        );
        assert_eq!(
            open_error(&to_site(), group.as_ref(), &refused),
            format!(
                "[7] outbound/selector[auto]: open connection to site.example:443 via trojan[proxy] server 203.0.113.5:443: {refused}"
            )
        );
        let group = named("selector", "auto", None, Some(direct));
        assert!(
            open_error(&to_site(), group.as_ref(), &refused)
                .contains("site.example:443 via direct[direct]: ")
        );
    }

    #[test]
    fn a_proxy_server_that_hangs_up_unanswered_is_reported() {
        let hint =
            |outbound: &Arc<dyn Outbound>, down, closed, error: Option<std::io::ErrorKind>| {
                server_hint(
                    &to_site(),
                    outbound.as_ref(),
                    down,
                    closed,
                    error.map(Into::into).as_ref(),
                )
            };
        let proxy = named("trojan", "proxy", Some("203.0.113.5:443"), None);
        let Some(Hint::Unanswered(warning)) = hint(&proxy, 0, true, None) else {
            panic!("closed by the server unanswered")
        };
        assert!(warning.starts_with("[7] outbound/trojan[proxy]: connection to site.example:443 via server 203.0.113.5:443 closed before any reply: check the credentials"), "{warning}");
        let Some(Hint::Unanswered(reset)) =
            hint(&proxy, 0, true, Some(std::io::ErrorKind::ConnectionReset))
        else {
            panic!("reset unanswered")
        };
        assert!(
            reset.contains(&format!(
                "closed before any reply ({}): ",
                std::io::Error::from(std::io::ErrorKind::ConnectionReset)
            )),
            "{reset}"
        );
        assert_eq!(hint(&proxy, 10, true, None), None, "answered");
        let Some(Hint::Unanswered(web)) = hint(&proxy, WEB_SERVER_400.len() as u64, true, None)
        else {
            panic!("a web server's 400")
        };
        assert_eq!(
            web,
            "[7] outbound/trojan[proxy]: connection to site.example:443 via server 203.0.113.5:443: got a web server's HTTP 400: wrong credentials or not a trojan server"
        );
        assert_eq!(
            hint(&proxy, WEB_SERVER_400.len() as u64, false, None),
            None,
            "the client closed first"
        );
        assert_eq!(
            hint(&proxy, 0, false, None),
            None,
            "the client closed first"
        );
        let direct = named("direct", "direct", None, None);
        assert_eq!(
            hint(&direct, 0, true, None),
            None,
            "a site may close unanswered"
        );
        let socks = named("socks", "socks", Some("203.0.113.5:1080"), None);
        assert_eq!(
            hint(&socks, 0, true, None),
            None,
            "the server has accepted the connection"
        );
        let mut packets = to_site();
        packets.network = Network::Udp;
        let Some(Hint::Unanswered(packet)) = server_hint(
            &packets,
            proxy.as_ref(),
            0,
            true,
            Some(&std::io::ErrorKind::UnexpectedEof.into()),
        ) else {
            panic!("a packet flow")
        };
        assert!(packet.starts_with("[7] outbound/trojan[proxy]: packet connection to site.example:443 via server 203.0.113.5:443 closed before any reply ("), "{packet}");
    }

    /// A status the server's transport failed the connection with is an error even after data.
    #[test]
    fn a_status_of_the_server_is_an_error_whenever_it_comes() {
        let proxy = named("trojan", "proxy", Some("203.0.113.5:443"), None);
        let status = ServerStatus::error(
            std::io::ErrorKind::Other,
            "gRPC status 14: upstream gone".into(),
        );
        let Some(Hint::Failed(failed)) =
            server_hint(&to_site(), proxy.as_ref(), 5, false, Some(&status))
        else {
            panic!("after a reply")
        };
        assert_eq!(
            failed,
            "[7] outbound/trojan[proxy]: connection to site.example:443 via server 203.0.113.5:443 failed: gRPC status 14: upstream gone"
        );
        let wrapped = std::io::Error::other(status);
        assert!(
            matches!(
                server_hint(&to_site(), proxy.as_ref(), 0, true, Some(&wrapped)),
                Some(Hint::Failed(_))
            ),
            "wrapped"
        );
        let broken = std::io::Error::other("gRPC status 14: upstream gone");
        assert_eq!(
            server_hint(&to_site(), proxy.as_ref(), 5, false, Some(&broken)),
            None,
            "a connection that broke"
        );
    }

    /// Unanswered packet flows are told only while no flow through the outbound is answered,
    /// and once in a while.
    #[test]
    fn unanswered_packet_flows_are_reported_sparingly() {
        let unanswered = Unanswered::default();
        let proxy = named("shadowsocks", "proxy", Some("203.0.113.5:8388"), None);
        let mut packets = to_site();
        packets.network = Network::Udp;
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let idle = Duration::from_secs(60);
        let warning = unanswered
            .ended(&packets, proxy.as_ref(), 0, idle, at(0))
            .expect("the first unanswered");
        assert_eq!(
            warning,
            "[7] outbound/shadowsocks[proxy]: packet connection to site.example:443 via server 203.0.113.5:8388 got no reply in 60s, and none through this outbound has lately: check the credentials (password, key), the transport, or whether the server relays UDP"
        );
        assert_eq!(
            unanswered.ended(&packets, proxy.as_ref(), 0, idle, at(60)),
            None,
            "reported lately"
        );
        assert!(
            unanswered
                .ended(&packets, proxy.as_ref(), 0, idle, at(600))
                .is_some(),
            "once more after a while"
        );
        assert_eq!(
            unanswered.ended(&packets, proxy.as_ref(), 40, idle, at(700)),
            None,
            "answered"
        );
        assert_eq!(
            unanswered.ended(&packets, proxy.as_ref(), 0, idle, at(1250)),
            None,
            "another was answered lately"
        );
        assert!(
            unanswered
                .ended(&packets, proxy.as_ref(), 0, idle, at(1300))
                .is_some(),
            "none answered lately"
        );
        let other = named("shadowsocks", "other", Some("203.0.113.6:8388"), None);
        assert!(
            unanswered
                .ended(&packets, other.as_ref(), 0, idle, at(1300))
                .is_some(),
            "each outbound on its own"
        );
        unanswered.answered("other", at(1900));
        assert_eq!(
            unanswered.ended(&packets, other.as_ref(), 0, idle, at(1950)),
            None,
            "a flow still open was answered"
        );
        let direct = named("direct", "direct", None, None);
        assert_eq!(
            unanswered.ended(&packets, direct.as_ref(), 0, idle, at(0)),
            None,
            "a destination may not answer"
        );
    }

    /// A rule-set's sweep that began before a reload judges nothing the reload judged since: by
    /// the replaced routing it would send a flow back to an outbound that is about to close.
    #[tokio::test]
    async fn a_sweep_by_a_replaced_routing_leaves_the_connections_alone() {
        let outbounds: [Arc<dyn Outbound>; 2] = [Arc::new(Silent), Arc::new(Silent)];
        let routing = |outbound: &Arc<dyn Outbound>| Routing {
            rules: Arc::new(NoRules),
            outbounds: Default::default(),
            default: Arc::clone(outbound),
            policies: Default::default(),
            dns: Arc::new(Pool(Arc::new(AtomicUsize::new(0)))),
            host: None,
            inbounds: Default::default(),
            veto: None,
            half_close_timeout: ours_api::dispatch::HALF_CLOSE_TIMEOUT,
        };
        let dispatcher = Dispatcher::new(routing(&outbounds[0]));
        let mut metadata = to_site();
        metadata.network = Network::Udp;
        let flow = Box::new(Watched(Arc::default()));
        dispatcher.route_packet(flow, metadata, Duration::from_secs(60));
        while dispatcher.tracker().is_empty() {
            tokio::task::yield_now().await;
        }
        let replaced = dispatcher.routing.load_full();
        dispatcher.switch(routing(&outbounds[1]));
        let cut = CutUsers::default();
        assert_eq!(dispatcher.settle(&cut), (0, 1));
        assert_eq!(dispatcher.reconsider(&replaced, &cut, None), (0, 0));
        dispatcher
            .tracker()
            .for_each(|flow| assert!(Arc::ptr_eq(&flow.outbound, &outbounds[1])));
    }
}
