//! A running configuration: its inbounds, outbounds and rule-sets and the dispatcher between
//! them, and the reload that moves it to another configuration.

use crate::plan::PlanBetween;
use ours_api::lock;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use std::sync::Mutex;

use ours_api::config::{Blocks, Config};
use ours_api::options::{NetworkStrategy, ReloadPolicy};
use ours_codec::RefKind;
use ours_config::options::{ReloadOptions, RouteOptions, RuntimeOptions};
use ours_json::{Node, Value};
use ours_runtime::quic_budget::QuicWindowBudget;
use tracing::{error, info};

use crate::adapter::{no_rule_sets, no_rules};
use crate::graph::{Graph, effective_tag};
use crate::modules::Modules;
use crate::runtime::Runtime;
use ours_api::access::{Accesses, UserKey, user_key};
use ours_api::adapter::{BoxFuture, Context, Inbound, Outbound, Outbounds, RuleSet, Updated};
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::dispatch::CutUsers;
use ours_api::dns::no_dns;
use ours_api::dns::{Dns, DnsCell, Resolver};
use ours_api::plan::Plan;
use ours_api::route::{Action, Rules};
use ours_api::{
    Build, ConnectionImpact, DialTable, Dispatch, DispatchControl, Endpoint, Policies, Routing,
    Services, Stage, Unit,
};

#[derive(Clone)]
struct Started {
    id: ComponentId,
    name: String,
    inbound: Arc<dyn Inbound>,
    /// The blocks it was built from: a reload compares them to tell a rebuild from a change it
    /// can apply in place.
    blocks: Blocks,
}

pub struct Instance {
    graph: Graph,
    inbounds: Vec<Started>,
    outbounds: HashMap<String, Arc<dyn Outbound>>,
    /// Their outbounds are in `outbounds` and their inbounds in `inbounds`.
    endpoints: HashMap<String, Endpoint>,
    default: Arc<dyn Outbound>,
    /// In the order of the configuration.
    rule_sets: Vec<(String, Arc<dyn RuleSet>)>,
    rules: Arc<dyn Rules>,
    dns: Arc<dyn Dns>,
    /// The configuration has no outbounds, so the direct one was added.
    implicit_direct: bool,
    dispatcher: Arc<dyn DispatchControl>,
    /// What the dispatcher published for the rest of the process: its own type, the tracker.
    published: Services,
    /// What the units published for the components of the configuration that runs.
    services: Services,
    units: Vec<Box<dyn Unit>>,
    /// The units' parts of the first configuration, committed when it starts.
    pending: Mutex<Vec<Box<dyn Stage>>>,
    own: Own,
}

/// What an instance holds for every configuration it runs, where a process would otherwise
/// share one: the components reach it through the services.
struct Own {
    /// Where outbounds find the DNS of the configuration that runs, across reloads.
    dns_cell: Arc<DnsCell>,
    /// The outbounds a `detour` names, which every dialer of the configuration reaches.
    dial_table: Arc<DialTable>,
    own_mark: ours_net_sys::OwnMark,
    clock: ours_clock::Clock,
    quic_window_budget: Arc<QuicWindowBudget>,
    accesses: Arc<Accesses>,
}

impl Default for Own {
    fn default() -> Own {
        Own {
            dns_cell: DnsCell::new(),
            dial_table: DialTable::new(),
            own_mark: ours_net_sys::OwnMark::default(),
            clock: ours_clock::Clock::default(),
            quic_window_budget: Arc::default(),
            accesses: Arc::default(),
        }
    }
}

impl Own {
    fn publish(&self, services: &mut Services) {
        services.insert(Arc::new(self.own_mark.clone()));
        services.insert(Arc::new(self.clock.clone()));
        services.insert(Arc::clone(&self.quic_window_budget));
        services.insert(Arc::clone(&self.accesses));
    }

    /// Takes the memory budgets of the configuration that runs from its `runtime` section.
    fn apply(&self, config: &Config) {
        self.quic_window_budget.set(
            config
                .sections
                .get::<RuntimeOptions>("runtime")
                .and_then(RuntimeOptions::quic_window_budget),
        );
    }
}

/// What a reload did.
#[derive(Debug)]
pub struct Reloaded {
    pub plan: Plan,
    /// Live connections that were closed: by the reload policy, with their inbound or with the
    /// access of their user.
    pub closed: usize,
    /// Live connections it kept.
    pub kept: usize,
}

/// A configuration built next to the running one: nothing in it is open yet.
struct Built {
    graph: Graph,
    /// Empty without a previous configuration.
    plan: Plan,
    /// For each inbound, whether it is new and still has to be started.
    inbounds: Vec<(Started, bool)>,
    outbounds: HashMap<String, Arc<dyn Outbound>>,
    endpoints: HashMap<String, Endpoint>,
    default: Arc<dyn Outbound>,
    /// For each rule-set, whether it is new and still has to be started.
    rule_sets: Vec<(String, Arc<dyn RuleSet>, bool)>,
    rules: Arc<dyn Rules>,
    dns: Arc<dyn Dns>,
    default_resolver: Option<Resolver>,
    implicit_direct: bool,
    routing: Routing,
    /// What components of this configuration reach by type: what the units published.
    services: Services,
    stages: Vec<Box<dyn Stage>>,
    /// Handed to the outbounds taken over from the running configuration only once the reload
    /// commits: until then they serve that configuration.
    host: Arc<dyn ours_api::host::Host>,
}

impl Built {
    /// Has every component that keeps something across restarts keep it in this
    /// configuration's cache file.
    fn attach_services(&self) {
        self.dns.attach_services(&self.services);
        for outbound in self.outbounds.values() {
            outbound.attach_services(&self.services);
        }
        for (_, rule_set, _) in &self.rule_sets {
            rule_set.attach_services(&self.services);
        }
    }

    fn fresh_rule_sets(&self) -> Vec<(String, Arc<dyn RuleSet>)> {
        self.rule_sets
            .iter()
            .filter(|(_, _, fresh)| *fresh)
            .map(|(tag, rule_set, _)| (tag.clone(), Arc::clone(rule_set)))
            .collect()
    }
}

impl Instance {
    /// Builds every component as `new` does, in the checking mode of the units, and lets it go:
    /// what `check` does, which must leave files and the network alone.
    pub fn check(config: &Config, modules: &Modules) -> Result<(), String> {
        build(
            config,
            modules,
            None,
            &modules.units(),
            &Own::default(),
            true,
        )
        .map(drop)
    }

    /// Builds every component without opening anything, so a configuration that fails here
    /// leaves the system as it was.
    pub fn new(config: &Config, modules: &Modules) -> Result<Self, String> {
        let units = modules.units();
        let own = Own::default();
        let built = build(config, modules, None, &units, &own, false)?;
        own.apply(config);
        built.attach_services();
        own.dns_cell
            .set(Arc::clone(&built.dns), built.default_resolver.clone());
        own.dial_table.set(built.outbounds.clone());
        let mut published = Services::new();
        let dispatcher = (modules.dispatcher())(built.routing, &mut published);
        Ok(Instance {
            graph: built.graph,
            inbounds: built
                .inbounds
                .into_iter()
                .map(|(started, _)| started)
                .collect(),
            outbounds: built.outbounds,
            endpoints: built.endpoints,
            default: built.default,
            rule_sets: built
                .rule_sets
                .into_iter()
                .map(|(tag, rule_set, _)| (tag, rule_set))
                .collect(),
            rules: built.rules,
            dns: built.dns,
            implicit_direct: built.implicit_direct,
            dispatcher,
            published,
            services: built.services,
            units,
            pending: Mutex::new(built.stages),
            own,
        })
    }

    /// Brings the rule-sets up to date and starts DNS by them, then opens the inbounds in order
    /// on every shard; if one fails, closes it and those already open.
    pub async fn start(&self, runtime: &Runtime) -> Result<(), String> {
        self.start_rule_sets(runtime).await?;
        if let Err(error) = self.dns.start() {
            close_rule_sets(&self.rule_sets);
            return Err(error);
        }
        for outbound in self.outbounds.values() {
            runtime.shards()[0].enter(|| outbound.start());
        }
        // As sing-box starts its services after DNS and before the inbounds: an NTP server may be
        // a domain, and the clock is right before anything that depends on it opens.
        let pending = std::mem::take(&mut *lock(&self.pending));
        for stage in pending {
            runtime.shards()[0].enter(|| stage.commit());
        }
        if let Err((error, closing)) =
            start_replacing(&self.inbounds, &[], &self.dispatcher, runtime)
        {
            for close in closing {
                close.await;
            }
            close_rule_sets(&self.rule_sets);
            for outbound in self.outbounds.values() {
                outbound.close();
            }
            return Err(error);
        }
        Ok(())
    }

    /// Brings the rule-sets up to date and keeps them so, without opening anything else: what
    /// `start` does first.
    pub async fn start_rule_sets(&self, runtime: &Runtime) -> Result<(), String> {
        let started = start_rule_sets(&self.rule_sets, &self.dispatcher, runtime).await;
        if started.is_err() {
            close_rule_sets(&self.rule_sets);
        }
        started
    }

    /// Build a reload candidate and estimate live connection impact without publishing it.
    /// Fresh rule sets/DNS/probes are not started, so this is a provisional snapshot.
    pub fn preview_reload(
        &self,
        config: &Config,
        modules: &Modules,
    ) -> Result<(Plan, ConnectionImpact), String> {
        // Checking mode: a preview opens no files a configuration names, as `check` opens none.
        let built = build(config, modules, Some(self), &self.units, &self.own, true)?;
        let closing = self
            .inbounds
            .iter()
            .filter(|started| {
                started.inbound.carries_connections()
                    && !built
                        .inbounds
                        .iter()
                        .any(|(kept, _)| Arc::ptr_eq(&kept.inbound, &started.inbound))
            })
            .map(|started| started.id.tag.clone())
            .collect();
        let (cut, _) = self.cut_users(config);
        let impact = self.dispatcher.preview(&built.routing, &cut, &closing);
        Ok((built.plan, impact))
    }

    /// The users `config` removes or changes, and those it has.
    fn cut_users(&self, config: &Config) -> (CutUsers, HashSet<UserKey>) {
        let current: HashSet<UserKey> = config
            .inbounds
            .iter()
            .enumerate()
            .flat_map(|(index, (name, blocks))| {
                let tag = effective_tag(name, index);
                users_of(blocks).map(move |user| user_key(&tag, &user.value))
            })
            .collect();
        let mut cut = CutUsers::default();
        for Started { id, blocks, .. } in &self.inbounds {
            for user in users_of(blocks) {
                if !current.contains(&user_key(&id.tag, &user.value)) {
                    let names = cut.0.entry(id.tag.clone()).or_default();
                    names.insert(name_of(&user.value).to_string());
                }
            }
        }
        (cut, current)
    }

    /// Moves to another configuration. Components the plan leaves unchanged keep running as they
    /// are, the rest are built first: if any of them fails to build, or a new rule-set to start,
    /// nothing changes. Then new connections go by the new routing, replaced inbounds hand their
    /// sockets over to the successors that open in their place — the ones nothing takes over close
    /// first, as they used to — users that were removed or changed lose their access, and the reload
    /// policies close the live connections they say to.
    /// If an inbound fails to open, the inbounds it replaced open again, the routing stays, and
    /// whatever it does not take over stays closed.
    pub async fn reload(
        &mut self,
        config: &Config,
        modules: &Modules,
        runtime: &Runtime,
    ) -> Result<Reloaded, String> {
        let mut built = build(config, modules, Some(self), &self.units, &self.own, false)?;
        let (cut, users) = self.cut_users(config);
        // Every failure must leave the routing as it was, so the point where everything has
        // committed is the one place the table may move: it swaps with the routing, below.
        let mut fresh_rule_sets = Unrouted(built.fresh_rule_sets());
        start_rule_sets(&fresh_rule_sets.0, &self.dispatcher, runtime).await?;
        if !Arc::ptr_eq(&built.dns, &self.dns) {
            built.dns.start()?;
        }

        let kept: HashSet<&ComponentId> = built
            .inbounds
            .iter()
            .filter(|(_, fresh)| !fresh)
            .map(|(started, _)| &started.id)
            .collect();
        let fresh: Vec<Started> = built
            .inbounds
            .iter()
            .filter(|(_, fresh)| *fresh)
            .map(|(started, _)| started.clone())
            .collect();
        let (replaced, closed): (Vec<Started>, Vec<Started>) = self
            .inbounds
            .iter()
            .filter(|started| !kept.contains(&started.id))
            .cloned()
            .partition(|started| replaced_by(&fresh, started).is_some());
        // An inbound nothing takes over lets go of its address before its successors open; one a
        // successor replaces keeps accepting until the successor has the socket, then stops.
        // The list follows each step: a reload dropped half way, as a stopping process drops it,
        // leaves `close` the inbounds that are open, once each.
        let mut ended = 0;
        for started in closed.iter().rev() {
            ended += self.close_carried(started);
            started.inbound.close().await;
            runtime.handover().release(&started.id);
            self.inbounds
                .retain(|listed| !Arc::ptr_eq(&listed.inbound, &started.inbound));
        }

        if let Err((error, closing)) = start_replacing(&fresh, &replaced, &self.dispatcher, runtime)
        {
            for close in closing {
                close.await;
            }
            // What the fresh ones opened themselves is nobody's now; what was handed over is
            // still the running ones'.
            for started in &fresh {
                if replaced_by(&replaced, started).is_none() {
                    runtime.handover().release(&started.id);
                }
            }
            if let Err((restore, closing)) =
                start_replacing(&closed, &[], &self.dispatcher, runtime)
            {
                for close in closing {
                    close.await;
                }
                error!("reopen inbounds after a failed reload: {restore}");
            }
            self.inbounds.extend(closed);
            return Err(error);
        }
        self.inbounds.extend(fresh.iter().cloned());
        for started in replaced.iter().rev() {
            ended += self.close_carried(started);
            started.inbound.close().await;
            self.inbounds
                .retain(|listed| !Arc::ptr_eq(&listed.inbound, &started.inbound));
        }
        // The units' parts start once the inbounds opened: a replaced service keeps running until
        // its successor does.
        for stage in std::mem::take(&mut built.stages) {
            runtime.shards()[0].enter(|| stage.commit());
        }

        built.attach_services();
        self.own
            .dns_cell
            .set(Arc::clone(&built.dns), built.default_resolver.clone());
        // The order of the steps from here on is modelled in formal/tla/Reload.tla.
        self.dispatcher.switch(built.routing);
        // Applied once the routing is in place, so a connection opened meanwhile already sees
        // the new rules; nothing taking over a socket can fail after this point.
        for ((started, _), (_, blocks)) in built.inbounds.iter().zip(&config.inbounds) {
            if let Some(previous) = self
                .inbounds
                .iter()
                .find(|previous| previous.id == started.id)
                && Arc::ptr_eq(&previous.inbound, &started.inbound)
                && previous.blocks != *blocks
            {
                previous.inbound.hot_changed(blocks);
            }
        }
        // Only then: before it, the users that are gone would still get in and open more.
        let (closed, kept) = self.dispatcher.settle(&cut);
        // This ends their sessions, and what they were opening while the others were closed.
        self.own.accesses.retain(&users);
        let late = self.dispatcher.close_revoked();
        fresh_rule_sets.0.clear();
        // The detour table moves with the routing, never before it: a detour must not resolve to
        // an outbound the running configuration does not route to yet, nor to one a failed reload
        // never started.
        self.own.dial_table.set(built.outbounds.clone());
        self.own.apply(config);
        let running = |outbound: &Arc<dyn Outbound>, among: &HashMap<String, Arc<dyn Outbound>>| {
            among.values().any(|other| Arc::ptr_eq(outbound, other))
        };
        for outbound in built.outbounds.values() {
            if running(outbound, &self.outbounds) {
                if let Some(cell) = outbound.host_cell() {
                    cell.set(Some(Arc::clone(&built.host)));
                }
            } else {
                runtime.shards()[0].enter(|| outbound.start());
            }
        }
        for outbound in self
            .outbounds
            .values()
            .filter(|old| !running(old, &built.outbounds))
        {
            outbound.close();
        }
        let retired_rule_sets: Vec<(String, Arc<dyn RuleSet>)> = self
            .rule_sets
            .iter()
            .filter(|(_, running)| {
                !built
                    .rule_sets
                    .iter()
                    .any(|(_, rule_set, _)| Arc::ptr_eq(running, rule_set))
            })
            .cloned()
            .collect();
        close_rule_sets(&retired_rule_sets);
        self.graph = built.graph;
        self.inbounds = built
            .inbounds
            .into_iter()
            .map(|(started, _)| started)
            .collect();
        self.outbounds = built.outbounds;
        self.endpoints = built.endpoints;
        self.default = built.default;
        self.rule_sets = built
            .rule_sets
            .into_iter()
            .map(|(tag, rule_set, _)| (tag, rule_set))
            .collect();
        self.rules = built.rules;
        self.dns = built.dns;
        self.implicit_direct = built.implicit_direct;
        self.services = built.services;
        Ok(Reloaded {
            plan: built.plan,
            closed: ended + closed + late,
            kept,
        })
    }

    /// Closes the live connections of an inbound about to close, if they end with it; returns how
    /// many.
    fn close_carried(&self, started: &Started) -> usize {
        match started.inbound.carries_connections() {
            true => self.dispatcher.close_inbound(&started.id.tag),
            false => 0,
        }
    }

    /// Closes the inbounds in reverse order, then stops updating the rule-sets and writes out
    /// the cache file; resolves once the inbounds' sockets are closed.
    pub async fn close(&self, runtime: &Runtime) {
        for started in self.inbounds.iter().rev() {
            started.inbound.close().await;
            runtime.handover().release(&started.id);
        }
        close_rule_sets(&self.rule_sets);
        for outbound in self.outbounds.values() {
            outbound.close();
        }
        for unit in self.units.iter().rev() {
            unit.close();
        }
    }

    pub fn dispatcher(&self) -> &Arc<dyn DispatchControl> {
        &self.dispatcher
    }

    pub fn outbounds(&self) -> &HashMap<String, Arc<dyn Outbound>> {
        &self.outbounds
    }

    /// The outbound `route.final` names: where what no rule routes goes.
    pub fn default_outbound(&self) -> &Arc<dyn Outbound> {
        &self.default
    }

    pub fn rules(&self) -> &Arc<dyn Rules> {
        &self.rules
    }

    pub fn dns(&self) -> &Arc<dyn Dns> {
        &self.dns
    }

    /// The outbounds a `detour` names in this configuration: what a dialer reaches once the
    /// table has moved with a reload.
    pub fn dial_table(&self) -> &Arc<DialTable> {
        &self.own.dial_table
    }

    /// What a module published of type `T`: for the configuration that runs, or for the
    /// instance, as the dispatcher's tracker.
    pub fn service<T: std::any::Any + Send + Sync>(&self) -> Option<Arc<T>> {
        self.services.get().or_else(|| self.published.get())
    }

    /// Where dialers find the DNS of the configuration that runs, across reloads.
    pub fn dns_cell(&self) -> &Arc<DnsCell> {
        &self.own.dns_cell
    }

    /// The time of this instance, which its `ntp` service corrects.
    pub fn clock(&self) -> &ours_clock::Clock {
        &self.own.clock
    }

    /// The mark every socket of this instance carries besides its own; `auto_nft` sets it.
    pub fn own_mark(&self) -> &ours_net_sys::OwnMark {
        &self.own.own_mark
    }
}

/// Builds a configuration's components, taking those the plan from `previous` leaves unchanged
/// from it instead.
fn build(
    config: &Config,
    modules: &Modules,
    previous: Option<&Instance>,
    units: &[Box<dyn Unit>],
    own: &Own,
    checking: bool,
) -> Result<Built, String> {
    let (dns_cell, outbound_table) = (&own.dns_cell, &own.dial_table);
    let route = config.sections.get::<RouteOptions>("route");
    reject_unimplemented(route)?;
    if let Some(route) = route {
        ours_config::options::tcp_congestion(&route.dial.tcp.congestion)
            .map_err(|error| format!("route: {error}"))?;
    }
    if config.sections.sets("ntp") {
        modules.section("ntp")?;
    }
    let default_mark = route.map_or(0, |route| route.dial.fwmark.0);
    let host: Arc<dyn ours_api::Host> = Arc::new(ours_runtime::host::SystemHost::detect(
        ours_config::options::host_options(route),
    ));
    let graph = Graph::build(config);
    let plan = previous
        .map(|previous| Plan::between(&previous.graph, &graph))
        .unwrap_or_default();
    let mut services = Services::of(Arc::clone(outbound_table));
    services.insert(Arc::clone(modules.extensions()));
    own.publish(&mut services);
    let mut stages = Vec::with_capacity(units.len());
    for unit in units {
        let mut build = Build {
            sections: &config.sections,
            plan: &plan,
            reload: previous.is_some(),
            checking,
            default_mark,
            dns: dns_cell,
            host: Some(&host),
            services: &mut services,
        };
        stages.push(unit.build(&mut build)?);
    }
    services.insert(Arc::new(ours_api::Dialing {
        default_mark,
        dns: Arc::clone(dns_cell),
        host: Arc::clone(&host),
    }));
    let cx = Context {
        default_mark,
        dns: dns_cell,
        host: Some(&host),
        services: &services,
    };
    let unchanged = |id: &ComponentId| plan.unchanged.contains(id);

    let mut outbounds = HashMap::new();
    let mut first = None;
    let default_direct;
    let implicit_direct = config.outbounds.is_empty();
    let configured: Vec<(String, &Blocks)> = if implicit_direct {
        // sing-box adds a direct outbound when the configuration has none.
        let empty = ours_json::Node::new(ours_json::Value::Object(Vec::new()));
        default_direct = Blocks::of(
            "direct",
            modules
                .decoders()
                .decode("outbounds", "direct", &empty, 0)
                .map_err(|error| error.message)?,
        );
        vec![("direct".to_string(), &default_direct)]
    } else {
        config
            .outbounds
            .iter()
            .enumerate()
            .map(|(index, (name, blocks))| (effective_tag(name, index), blocks))
            .collect()
    };
    for (tag, blocks) in configured {
        let reusable = match previous {
            Some(previous) if implicit_direct => previous.implicit_direct,
            Some(_) => unchanged(&ComponentId::new(ComponentKind::Outbound, tag.as_str())),
            None => false,
        };
        let reused = previous
            .and_then(|previous| previous.outbounds.get(&tag))
            .filter(|_| reusable);
        let outbound = match reused {
            Some(outbound) => Arc::clone(outbound),
            None => blocks
                .kind()
                .ok_or_else(|| "no protocol block".to_string())
                .and_then(|kind| modules.outbound(kind))
                .and_then(|build| build(&tag, blocks, &cx))
                .map_err(|error| format!("outbound `{tag}`: {error}"))?,
        };
        if !reusable
            && let Some(group) = outbound.as_group()
            && let Some(old) = previous
                .and_then(|previous| previous.outbounds.get(&tag))
                .and_then(|old| old.as_group())
        {
            group.inherit_selection(old);
        }
        first.get_or_insert_with(|| Arc::clone(&outbound));
        if reused.is_none()
            && let Some(cell) = outbound.host_cell()
        {
            cell.set(Some(Arc::clone(&host)));
        }
        outbounds.insert(tag, outbound);
    }

    let mut endpoints = HashMap::new();
    for (tag, blocks) in &config.endpoints {
        let unchanged_both = unchanged(&ComponentId::new(ComponentKind::Outbound, tag.as_str()))
            && unchanged(&ComponentId::new(ComponentKind::Inbound, tag.as_str()));
        let reused = previous
            .and_then(|previous| previous.endpoints.get(tag))
            .filter(|_| unchanged_both);
        let endpoint = match reused {
            Some(endpoint) => endpoint.clone(),
            None => blocks
                .kind()
                .ok_or_else(|| "no protocol block".to_string())
                .and_then(|kind| modules.endpoint(kind))
                .and_then(|build| build(tag, blocks, &cx))
                .map_err(|error| format!("endpoint `{tag}`: {error}"))?,
        };
        if outbounds.contains_key(tag) {
            return Err(format!("endpoint `{tag}`: an outbound has the same name"));
        }
        if reused.is_none()
            && let Some(cell) = endpoint.outbound.host_cell()
        {
            cell.set(Some(Arc::clone(&host)));
        }
        outbounds.insert(tag.clone(), Arc::clone(&endpoint.outbound));
        endpoints.insert(tag.clone(), endpoint);
    }

    // Once every outbound is built, as sing-box's manager checks before starting them: a `direct`
    // outbound with a `detour` is refused by the outbound itself first.
    check_outbound_dependencies(&graph)?;

    let final_tag = route
        .map(|route| route.r#final.as_str())
        .unwrap_or_default();
    let default: Arc<dyn Outbound> = if final_tag.is_empty() {
        first.expect("at least one outbound")
    } else {
        outbounds
            .get(final_tag)
            .cloned()
            .ok_or_else(|| format!("`final` names `{final_tag}`, which is no outbound or group"))?
    };

    let mut rule_sets: Vec<(String, Arc<dyn RuleSet>, bool)> = Vec::new();
    for (tag, blocks) in &config.rule_sets {
        if rule_sets.iter().any(|(known, _, _)| known == tag) {
            return Err(format!("duplicate rule-set tag: {tag}"));
        }
        let id = ComponentId::new(ComponentKind::RuleSet, tag.as_str());
        let running = previous.filter(|_| unchanged(&id)).and_then(|previous| {
            previous
                .rule_sets
                .iter()
                .find(|(running, _)| running == tag)
        });
        let (built, fresh) = match running {
            Some((_, running)) => (Arc::clone(running), false),
            None => {
                let outbounds = Outbounds {
                    tagged: &outbounds,
                    default: &default,
                };
                let built =
                    (modules.rule_sets().unwrap_or(no_rule_sets))(tag, blocks, &outbounds, &cx)
                        .map_err(|error| format!("rule-set `{tag}`: {error}"))?;
                // It starts before the reload commits, and starts from what it saved.
                built.attach_services(&services);
                (built, true)
            }
        };
        rule_sets.push((tag.clone(), built, fresh));
    }

    let by_tag: HashMap<String, Arc<dyn RuleSet>> = rule_sets
        .iter()
        .map(|(tag, rule_set, _)| (tag.clone(), Arc::clone(rule_set)))
        .collect();
    let dns = {
        let outbounds = Outbounds {
            tagged: &outbounds,
            default: &default,
        };
        (modules.dns().unwrap_or(no_dns))(
            &config.sections,
            &outbounds,
            &by_tag,
            previous.map(|previous| &previous.dns),
            &plan,
            &ours_api::DnsContext {
                dns: Arc::downgrade(dns_cell),
                host: Some(Arc::clone(&host)),
                services: services.clone(),
            },
        )?
    };
    let default_resolver = route
        .and_then(|route| route.default_domain_resolver.as_ref())
        .map(ours_config::options::resolver);

    let route_id = ComponentId::singleton(ComponentKind::Route);
    let rules = match previous.filter(|_| unchanged(&route_id)) {
        Some(previous) => Arc::clone(&previous.rules),
        None => (modules.rules().unwrap_or(no_rules))(&config.sections, &by_tag, Some(&host))?,
    };
    host.probe(rules.dependencies())?;
    for index in 0..rules.len() {
        if let Action::Route { outbound, .. }
        | Action::Bypass {
            outbound: Some(outbound),
            ..
        } = rules.action(index)
            && !outbounds.contains_key(outbound)
        {
            return Err(format!("rule[{index}]: outbound not found: {outbound}"));
        }
    }

    let mut inbounds = Vec::new();
    for (index, (name, blocks)) in config.inbounds.iter().enumerate() {
        let tag = effective_tag(name, index);
        let id = ComponentId::new(ComponentKind::Inbound, tag.as_str());
        let running = previous
            .filter(|_| unchanged(&id))
            .and_then(|previous| previous.inbounds.iter().find(|started| started.id == id));
        if let Some(started) = running {
            started
                .inbound
                .validate_hot(blocks)
                .map_err(|error| format!("inbound `{tag}`: {error}"))?;
            inbounds.push((
                Started {
                    blocks: blocks.clone(),
                    ..started.clone()
                },
                false,
            ));
            continue;
        }
        let kind = blocks
            .kind()
            .ok_or_else(|| format!("inbound `{tag}`: no protocol block"))?;
        let built = modules
            .inbound(kind)
            .and_then(|build| build(&tag, blocks, &cx))
            .map_err(|error| format!("inbound `{tag}`: {error}"))?;
        built
            .attach(&cx, outbound_table)
            .map_err(|error| format!("inbound `{tag}`: {error}"))?;
        inbounds.push((
            Started {
                id,
                name: format!("inbound/{kind}[{tag}]"),
                inbound: built,
                blocks: blocks.clone(),
            },
            true,
        ));
    }
    for (tag, blocks) in &config.endpoints {
        let id = ComponentId::new(ComponentKind::Inbound, tag.as_str());
        let endpoint = &endpoints[tag];
        let running = previous.filter(|_| unchanged(&id)).and_then(|previous| {
            previous.inbounds.iter().find(|started| {
                started.id == id && Arc::ptr_eq(&started.inbound, &endpoint.inbound)
            })
        });
        match running {
            Some(started) => inbounds.push((started.clone(), false)),
            None => {
                let kind = blocks.kind().unwrap_or_default();
                endpoint
                    .inbound
                    .attach(&cx, outbound_table)
                    .map_err(|error| format!("endpoint `{tag}`: {error}"))?;
                inbounds.push((
                    Started {
                        id,
                        name: format!("endpoint/{kind}[{tag}]"),
                        inbound: Arc::clone(&endpoint.inbound),
                        blocks: blocks.clone(),
                    },
                    true,
                ));
            }
        }
    }

    shared_listen(&inbounds)?;

    let policies = Policies {
        default: config
            .sections
            .get::<ReloadOptions>("reload")
            .map(|reload| reload.connections)
            .unwrap_or_default(),
        inbounds: policies(&[config.inbounds.as_slice(), config.endpoints.as_slice()].concat()),
        outbounds: policies(&[config.outbounds.as_slice(), config.endpoints.as_slice()].concat()),
    };

    let routing = Routing {
        rules: Arc::clone(&rules),
        outbounds: outbounds.clone(),
        default: Arc::clone(&default),
        policies,
        dns: Arc::clone(&dns),
        host: Some(Arc::clone(&host)),
        inbounds: inbounds
            .iter()
            .map(|(started, _)| (started.id.tag.clone(), Arc::clone(&started.inbound)))
            .collect(),
        veto: services
            .get::<ours_api::dispatch::Vetoes>()
            .map(|vetoes| Arc::clone(&vetoes.0)),
        half_close_timeout: route
            .and_then(|route| {
                u64::try_from(route.tcp_half_close_timeout.as_nanos())
                    .ok()
                    .filter(|&nanos| nanos > 0)
            })
            .map_or(
                ours_api::dispatch::HALF_CLOSE_TIMEOUT,
                std::time::Duration::from_nanos,
            ),
    };
    Ok(Built {
        default,
        graph,
        plan,
        inbounds,
        outbounds,
        endpoints,
        rule_sets,
        rules,
        dns,
        default_resolver,
        implicit_direct,
        routing,
        services,
        stages,
        host,
    })
}

/// Refuses a configuration whose outbounds name a tag nothing answers to, or whose outbounds or
/// inbounds depend on each other in a cycle, as sing-box's outbound manager does before it starts any: a typo in `detour` must
/// fail the build rather than close every connection that reaches it.
fn check_outbound_dependencies(graph: &Graph) -> Result<(), String> {
    for component in graph.components() {
        for reference in &component.unresolved {
            match reference.kind {
                RefKind::Outbound if component.id.kind == ComponentKind::Outbound => {
                    return Err(format!(
                        "outbound `{}` names `{}`, which is no outbound or group",
                        component.id.tag, reference.tag
                    ));
                }
                // A tag does not resolve to its own inbound, so a `detour` to itself lands here.
                RefKind::Inbound
                    if component.id.kind == ComponentKind::Inbound
                        && reference.tag == component.id.tag =>
                {
                    let tag = &component.id.tag;
                    return Err(format!("circular inbound detour: {tag} -> {tag}"));
                }
                // An inbound named in a rule or a `detour` that is not there would never match:
                // a typo, not a rule that is off.
                RefKind::Inbound => {
                    return Err(format!(
                        "{} names inbound `{}`, which is not in the configuration",
                        component.id, reference.tag
                    ));
                }
                _ => {}
            }
        }
    }
    // Inbounds `detour` into each other as outbounds do: a cycle there hands one packet around
    // forever, each turn a new task.
    let dependencies: HashMap<&ComponentId, Vec<&ComponentId>> = graph
        .components()
        .filter(|component| {
            matches!(
                component.id.kind,
                ComponentKind::Outbound | ComponentKind::Inbound
            )
        })
        .map(|component| {
            let deps = component
                .dependencies
                .iter()
                .filter(|id| id.kind == component.id.kind)
                .collect();
            (&component.id, deps)
        })
        .collect();
    // Iterative depth-first: the chain length comes from the configuration, so a recursive walk
    // could overflow the stack on a long detour chain before it ever reports the cycle. `path` is
    // the chain being walked, `stack` the nodes on it with the edge each is at.
    let mut done: HashSet<&ComponentId> = HashSet::new();
    let mut path: Vec<&ComponentId> = Vec::new();
    let mut stack: Vec<(&ComponentId, usize)> = Vec::new();
    for &start in dependencies.keys() {
        if done.contains(start) {
            continue;
        }
        path.push(start);
        stack.push((start, 0));
        while let Some((tag, next)) = stack.last_mut() {
            let tag = *tag;
            let edges = dependencies.get(tag).map(Vec::as_slice).unwrap_or_default();
            let mut descended = false;
            while let Some(&dependency) = edges.get(*next) {
                *next += 1;
                if let Some(at) = path.iter().position(|seen| *seen == dependency) {
                    let mut chain: Vec<&str> =
                        path[at..].iter().map(|id| id.tag.as_str()).collect();
                    chain.push(&dependency.tag);
                    let what = match dependency.kind {
                        ComponentKind::Inbound => "inbound detour",
                        _ => "outbound dependency",
                    };
                    return Err(format!("circular {what}: {}", chain.join(" -> ")));
                }
                if !done.contains(dependency) {
                    path.push(dependency);
                    stack.push((dependency, 0));
                    descended = true;
                    break;
                }
            }
            if !descended {
                path.pop();
                done.insert(tag);
                stack.pop();
            }
        }
    }
    Ok(())
}

/// The outbound a build error is about and the error itself, when one outbound failed to build.
pub fn failed_outbound(error: &str) -> Option<(&str, &str)> {
    error.strip_prefix("outbound `")?.split_once("`: ")
}

/// What an inbound's successor must share with it to take its sockets over: the same identity
/// and type, and listening sockets bound the same, so the sockets it listens on are the sockets
/// the running one holds.
fn replaced_by(fresh: &[Started], started: &Started) -> Option<usize> {
    let identity = started.inbound.socket_identity()?;
    fresh.iter().position(|successor| {
        successor.id == started.id
            && successor.blocks.kind() == started.blocks.kind()
            && successor.inbound.socket_identity().as_ref() == Some(&identity)
            // An inherited UDP socket retains its old options, and cannot be handed over
            // if only one of the inbounds opens it.
            && successor.inbound.udp_listener_fragmentation()
                == started.inbound.udp_listener_fragmentation()
    })
}

/// The `users` of an inbound's protocol block.
fn users_of(blocks: &Blocks) -> impl Iterator<Item = &Node> {
    let members = match blocks.kind().and_then(|kind| blocks.canonical_of(kind)) {
        Some(Value::Object(members)) => members.as_slice(),
        _ => &[],
    };
    members
        .iter()
        .find(|member| member.key == "users")
        .and_then(|member| match &member.value.value {
            Value::Array(users) => Some(users),
            _ => None,
        })
        .into_iter()
        .flatten()
}

/// The name a user's connections carry; empty for a user without one.
fn name_of(user: &Value) -> &str {
    let Value::Object(members) = user else {
        return "";
    };
    members
        .iter()
        .find(|member| matches!(member.key.as_str(), "name" | "username"))
        .and_then(|member| match &member.value.value {
            Value::String(name) => Some(name.as_str()),
            _ => None,
        })
        .unwrap_or_default()
}

/// The entities' own reload policies, by name: the kernel's `reload` block of each.
fn policies(entities: &[(String, Blocks)]) -> HashMap<String, ReloadPolicy> {
    entities
        .iter()
        .enumerate()
        .filter_map(|(index, (name, blocks))| {
            Some((
                effective_tag(name, index),
                *blocks.get::<ReloadPolicy>("reload")?,
            ))
        })
        .collect()
}

type Closing = Vec<BoxFuture<'static, ()>>;

/// Two inbounds on one address in a network both take: the shards of each share it with
/// `SO_REUSEPORT`, so both would open and split the connections between them.
fn shared_listen(inbounds: &[(Started, bool)]) -> Result<(), String> {
    let listening: Vec<_> = inbounds
        .iter()
        .filter_map(|(started, _)| {
            let identity = started.inbound.socket_identity()?;
            let kind = started.name.split('/').next().unwrap_or_default();
            Some((kind, &started.id.tag, identity, started.inbound.networks()))
        })
        .collect();
    for (index, (kind, tag, identity, networks)) in listening.iter().enumerate() {
        for (_, earlier, other, others) in &listening[..index] {
            let network = if networks.tcp && others.tcp {
                "tcp"
            } else if networks.udp && others.udp {
                "udp"
            } else {
                continue;
            };
            if collides(identity, other) {
                return Err(format!(
                    "{kind} `{tag}` listens on port {} ({network}) as inbound `{earlier}` does",
                    identity.port
                ));
            }
        }
    }
    Ok(())
}

/// Whether the kernel would give the two sockets the same address: the same port in one
/// namespace on addresses that overlap, `::` taking IPv4 as well.
fn collides(one: &ours_api::SocketIdentity, another: &ours_api::SocketIdentity) -> bool {
    use std::net::{IpAddr, Ipv6Addr};
    let ip = |identity: &ours_api::SocketIdentity| match identity.address.as_str() {
        "" => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        address => address.parse::<IpAddr>().ok(),
    };
    let overlap = match (ip(one), ip(another)) {
        (Some(a), Some(b)) => {
            a == b
                || a == Ipv6Addr::UNSPECIFIED
                || b == Ipv6Addr::UNSPECIFIED
                || (a.is_ipv4() && b.is_ipv4() && (a.is_unspecified() || b.is_unspecified()))
        }
        _ => one.address == another.address,
    };
    let interfaces = one.bind_interface.is_empty()
        || another.bind_interface.is_empty()
        || one.bind_interface == another.bind_interface;
    one.port != 0 && one.port == another.port && overlap && interfaces && one.netns == another.netns
}

/// Starts `fresh` inbounds in order on every shard: those replacing one of `replaced` on the
/// sockets it hands over, the rest as usual. A failure closes what was opened, the failing one
/// too, as it may run on the shards before, and returns the closings along with the error.
fn start_replacing(
    fresh: &[Started],
    replaced: &[Started],
    dispatcher: &Arc<dyn DispatchControl>,
    runtime: &Runtime,
) -> Result<(), (String, Closing)> {
    let mut opened: Vec<&Started> = Vec::new();
    for started in fresh {
        opened.push(started);
        let source = replaced_by(replaced, started).map(|index| &replaced[index]);
        for shard in runtime.shards() {
            let info = if source.is_some() {
                shard.handed()
            } else {
                shard.owned()
            };
            if let Err(error) = shard.enter(|| {
                started.inbound.start(
                    Arc::clone(dispatcher) as Arc<dyn Dispatch>,
                    &info,
                    runtime.handover(),
                )
            }) {
                let closing = opened
                    .iter()
                    .rev()
                    .map(|started| started.inbound.close())
                    .collect();
                return Err((format!("start {}: {error}", started.name), closing));
            }
        }
    }
    Ok(())
}

/// Starts rule-sets on the first shard, all at once, and waits for them to be up to date.
async fn start_rule_sets(
    rule_sets: &[(String, Arc<dyn RuleSet>)],
    dispatcher: &Arc<dyn DispatchControl>,
    runtime: &Runtime,
) -> Result<(), String> {
    let shard = &runtime.shards()[0];
    let started: Vec<_> = rule_sets
        .iter()
        .map(|(tag, rule_set)| {
            shard.enter(|| {
                ours_api::task::spawn(Arc::clone(rule_set).start(updated(dispatcher, tag)))
            })
        })
        .collect();
    for ((tag, _), start) in rule_sets.iter().zip(started) {
        let result = start.await.unwrap_or_else(|error| Err(error.to_string()));
        result.map_err(|error| format!("rule-set `{tag}`: {error}"))?;
    }
    Ok(())
}

/// Rule-sets a reload started, closed unless the routing moves to them.
struct Unrouted(Vec<(String, Arc<dyn RuleSet>)>);

impl Drop for Unrouted {
    fn drop(&mut self) {
        close_rule_sets(&self.0);
    }
}

fn close_rule_sets(rule_sets: &[(String, Arc<dyn RuleSet>)]) {
    for (_, rule_set) in rule_sets {
        rule_set.close();
    }
}

/// Has the dispatcher walk the connections a rule-set's update may route elsewhere.
fn updated(dispatcher: &Arc<dyn DispatchControl>, tag: &str) -> Updated {
    let dispatcher = Arc::downgrade(dispatcher);
    let tag = tag.to_string();
    Arc::new(move || {
        if let Some(dispatcher) = dispatcher.upgrade() {
            let (closed, kept) = dispatcher.rule_set_updated(&tag);
            info!("updated rule-set {tag}: {closed} connections closed, {kept} kept");
        }
    })
}

/// Sections and fields the runtime does not act on yet. Running without them would route
/// differently from what the configuration says, so they fail loudly. This runs when an instance
/// is built, and not while checking or formatting a configuration, which must keep accepting
/// what sing-box accepts.
fn reject_unimplemented(route: Option<&RouteOptions>) -> Result<(), String> {
    // Every route option is acted on: the host reads `find_process`, `find_neighbor` and
    // `dhcp_lease_files`, and the dialers take the interface defaults. A strategy without a
    // monitor to detect interfaces with has nothing to choose from, so it is refused here.
    if let Some(route) = route
        && route
            .dial
            .interfaces
            .strategy
            .is_some_and(|strategy| strategy != NetworkStrategy::Default)
        && !route.auto_detect_interface
        && route.dial.interface.is_empty()
    {
        return Err(
            "`auto_detect_interface` is required by `route.dial.interfaces.strategy`".to_string(),
        );
    }
    Ok(())
}
