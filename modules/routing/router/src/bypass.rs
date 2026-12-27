//! What the route rules send to the kernel and what only the process can carry, from the rules
//! alone: the capture set of `auto_nft` and the DNS answers it lets through.
//!
//! The compiled rules, rule-sets included, are evaluated in three values over cells: the
//! boundaries of every `ip_cidr`, `ip_is_private`, `port` and `port_range` cut the destination
//! and source spaces so that inside a cell those conditions are all decided, as `network` and
//! `ip_version` are by the protocol and family. What the analysis is told decides more: the
//! inbound, and the domain, which is unknown, absent or given. Everything else (a sniffed
//! protocol, a process, a rule-set the caller keeps out) is unknown.
//!
//! A walk records every action a cell may reach: a rule that surely matches ends it, one that
//! may match adds its action and goes on. The kernel carries a cell when every action it may
//! reach goes there: a plain `direct` or `bypass`. A rejection, DNS hijacking, a changed
//! destination or dial, or any other outbound keeps it for the process.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ours_api::dns::{RealAnswer, RealAnswers};
use ours_api::route::{Action, RejectMethod, Rules};
use ours_config::options::RouteOptions;

use crate::item::Scope;
use crate::rule_set::RuleSetItem;
use crate::{Condition, Group, Groups, Router};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// How `auto_nft` picks what it captures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// The fake-ip ranges and the addresses rules may send to the process; a domain is not
    /// known for a real address, and the final outbound counts as the kernel.
    Rules,
    /// Everything but what the rules surely send to the kernel.
    All,
}

/// Flows from a source range to a destination range, over one protocol, to a range of ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Range {
    pub source: (IpAddr, IpAddr),
    pub destination: (IpAddr, IpAddr),
    pub protocol: u8,
    pub ports: (u16, u16),
}

impl Range {
    fn holds(&self, address: IpAddr, source: Option<IpAddr>) -> bool {
        let within = |(first, last): (IpAddr, IpAddr), address: IpAddr| match (first, last, address)
        {
            (IpAddr::V4(first), IpAddr::V4(last), IpAddr::V4(address)) => {
                (first..=last).contains(&address)
            }
            (IpAddr::V6(first), IpAddr::V6(last), IpAddr::V6(address)) => {
                (first..=last).contains(&address)
            }
            _ => false,
        };
        within(self.destination, address) && source.is_none_or(|source| within(self.source, source))
    }
}

/// What `auto_nft` captures, and why.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capture {
    pub elements: Vec<Range>,
    pub notes: Vec<String>,
}

pub(crate) use ours_api::rules::{DomainProbe, Probe, Truth};

/// Where a rule's action takes a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Effect {
    /// Somewhere the kernel goes by itself: a `direct` that dials nothing differently, `bypass`.
    Kernel,
    /// Nowhere yet: the walk goes on.
    Continue,
    Block {
        drop: bool,
    },
    /// Anything only the process does.
    Process,
}

/// What actions a walk may reach.
#[derive(Clone, Copy, Debug, Default)]
struct Reached {
    kernel: bool,
    refuse: bool,
    drop: bool,
    process: bool,
    /// The first rule that may reach somewhere other than the kernel, and whether it surely
    /// matched; `None` for the final outbound.
    cause: Option<(Option<usize>, bool)>,
}

impl Reached {
    fn add(&mut self, effect: Effect, cause: Option<usize>, sure: bool) {
        match effect {
            Effect::Kernel => self.kernel = true,
            Effect::Continue => {}
            Effect::Block { drop: true } => self.drop = true,
            Effect::Block { drop: false } => self.refuse = true,
            Effect::Process => self.process = true,
        }
        if !matches!(effect, Effect::Kernel | Effect::Continue) && self.cause.is_none() {
            self.cause = Some((cause, sure));
        }
    }

    fn kernel_only(&self) -> bool {
        !(self.refuse || self.drop || self.process)
    }
}

/// A rule's groups as a three-valued `GroupMatch`: which it has, and how sure each is to match.
#[derive(Clone, Copy)]
struct Matched {
    required: u8,
    satisfied: [Truth; 4],
}

impl Matched {
    fn new() -> Matched {
        Matched {
            required: 0,
            satisfied: [Truth::False; 4],
        }
    }

    fn done(self) -> Truth {
        (0..4)
            .filter(|bit| self.required & (1 << bit) != 0)
            .fold(Truth::True, |done, bit| done.and(self.satisfied[bit]))
    }

    fn merge(self, other: Matched) -> Matched {
        let mut satisfied = self.satisfied;
        for (mine, theirs) in satisfied.iter_mut().zip(other.satisfied) {
            *mine = mine.or(theirs);
        }
        Matched {
            required: self.required | other.required,
            satisfied,
        }
    }
}

struct Evaluator<'a> {
    /// Rule-sets the configuration keeps out of the analysis.
    opaque: &'a HashSet<String>,
}

impl Evaluator<'_> {
    /// `Groups::evaluate` on a connection: whether every condition of its own matches, and how
    /// the groups do.
    fn evaluate(&self, groups: &Groups, probe: &Probe<'_>, scope: Scope) -> (Truth, Matched) {
        let mut each = Truth::True;
        let mut matched = Matched::new();
        for (group, item) in &groups.items {
            let truth = item.decide(probe, scope);
            let bit = match group {
                Group::Each => {
                    each = each.and(truth);
                    continue;
                }
                Group::SourceAddress => 0,
                Group::SourcePort => 1,
                Group::DestinationAddress => 2,
                Group::DestinationIp if scope.match_source => 0,
                Group::DestinationIp => 2,
                Group::DestinationPort => 3,
            };
            matched.required |= 1 << bit;
            matched.satisfied[bit] = matched.satisfied[bit].or(truth);
        }
        (each, matched)
    }

    fn groups(&self, groups: &Groups, probe: &Probe<'_>, scope: Scope) -> Truth {
        if groups.items.is_empty() && groups.rule_set.is_none() {
            return Truth::True;
        }
        let (each, matched) = self.evaluate(groups, probe, scope);
        let found = match &groups.rule_set {
            Some(rule_set) => self.rule_set(rule_set, matched, probe),
            None => matched.done(),
        };
        let truth = each.and(found);
        if groups.invert { truth.not() } else { truth }
    }

    /// `RuleSetItem::matches`: a rule-set of one plain rule merges into the outer groups, any
    /// other matches once they are done.
    fn rule_set(&self, item: &RuleSetItem, outer: Matched, probe: &Probe<'_>) -> Truth {
        let scope = Scope {
            match_source: item.match_source,
            ..Scope::default()
        };
        let mut found = Truth::False;
        for set in &item.sets {
            if self.opaque.contains(&set.tag) {
                found = found.or(Truth::Unknown);
                continue;
            }
            let content = set.content.load();
            if let Some(branch) = content.mergeable() {
                let (each, matched) = self.evaluate(branch, probe, scope);
                found = found.or(each.and(outer.merge(matched).done()));
                continue;
            }
            let any = content.rules.iter().fold(Truth::False, |any, rule| {
                any.or(self.condition(rule, probe, scope))
            });
            found = found.or(outer.done().and(any));
        }
        found
    }

    fn condition(&self, condition: &Condition, probe: &Probe<'_>, scope: Scope) -> Truth {
        match condition {
            Condition::Default(groups) => self.groups(groups, probe, scope),
            Condition::Logical { and, rules, invert } => {
                let start = if *and { Truth::True } else { Truth::False };
                let truth = rules.iter().fold(start, |truth, rule| {
                    let sub = self.condition(rule, probe, Scope::default());
                    if *and { truth.and(sub) } else { truth.or(sub) }
                });
                if *invert { truth.not() } else { truth }
            }
        }
    }
}

/// Where the rules' conditions draw boundaries.
#[derive(Default)]
pub(crate) struct Bounds {
    pub destinations: Vec<(IpAddr, Option<IpAddr>)>,
    pub ports: Vec<u32>,
    pub sources: Vec<(IpAddr, Option<IpAddr>)>,
}

/// An address range and the port ranges bypassed for every address in it.
type Row = ((u128, u128), Vec<(u16, u16)>);

/// Every boundary a condition draws, its rule-sets' included.
fn collect_bounds(
    condition: &Condition,
    scope: Scope,
    opaque: &HashSet<String>,
    bounds: &mut Bounds,
) {
    match condition {
        Condition::Default(groups) => {
            for (_, item) in &groups.items {
                item.bounds(scope, bounds);
            }
            if let Some(rule_set) = &groups.rule_set {
                let inner = Scope {
                    match_source: rule_set.match_source,
                    ..Scope::default()
                };
                for set in rule_set
                    .sets
                    .iter()
                    .filter(|set| !opaque.contains(&set.tag))
                {
                    for rule in &set.content.load().rules {
                        collect_bounds(rule, inner, opaque, bounds);
                    }
                }
            }
        }
        Condition::Logical { rules, .. } => rules
            .iter()
            .for_each(|rule| collect_bounds(rule, Scope::default(), opaque, bounds)),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn max(self) -> u128 {
        match self {
            Family::V4 => u128::from(u32::MAX),
            Family::V6 => u128::MAX,
        }
    }

    fn value(self, address: IpAddr) -> Option<u128> {
        match (self, address) {
            (Family::V4, IpAddr::V4(v4)) => Some(u128::from(u32::from(v4))),
            (Family::V6, IpAddr::V6(v6)) => Some(u128::from(v6)),
            _ => None,
        }
    }

    fn address(self, value: u128) -> IpAddr {
        match self {
            Family::V4 => IpAddr::V4(Ipv4Addr::from(value as u32)),
            Family::V6 => IpAddr::V6(Ipv6Addr::from(value)),
        }
    }
}

/// The settings that let a configuration's `direct` dial differently from the kernel's own
/// forwarding: then no `direct` goes to the kernel.
fn route_dials_differently(route: Option<&RouteOptions>) -> Option<&'static str> {
    let route = route?;
    [
        (!route.dial.interface.is_empty(), "route.default_interface"),
        (route.auto_detect_interface, "route.auto_detect_interface"),
        (route.dial.fwmark.0 != 0, "route.default_mark"),
        (
            route.dial.interfaces.strategy.is_some(),
            "route.default_network_strategy",
        ),
        (
            !route.dial.tcp.congestion.is_empty(),
            "route.default_tcp_congestion",
        ),
    ]
    .into_iter()
    .find_map(|(set, name)| set.then_some(name))
}

/// What the analysis asks of the configuration that runs, beside its rules: where each built
/// outbound takes a connection, and the addresses that only mean something to the proxy.
#[derive(Clone)]
pub struct World {
    outbounds: HashMap<String, Effect>,
    last: Effect,
    fake: Vec<(IpAddr, IpAddr)>,
}

impl World {
    /// `route` is the kernel's part of the `route` section; `default` the outbound `final` names;
    /// `fake` what the DNS module published.
    pub fn of(
        route: Option<&RouteOptions>,
        outbounds: &HashMap<String, Arc<dyn ours_api::Outbound>>,
        default: &dyn ours_api::Outbound,
        fake: Option<&ours_api::dns::FakeRanges>,
    ) -> World {
        let dials_differently = route_dials_differently(route);
        let effect = |outbound: &dyn ours_api::Outbound| {
            if dials_differently.is_none() && outbound.transparent() {
                Effect::Kernel
            } else if outbound.kind() == "block" {
                Effect::Block { drop: false }
            } else {
                Effect::Process
            }
        };
        World {
            outbounds: outbounds
                .iter()
                .map(|(tag, outbound)| (tag.clone(), effect(outbound.as_ref())))
                .collect(),
            last: effect(default),
            fake: fake.map(|ranges| ranges.0.clone()).unwrap_or_default(),
        }
    }

    /// Where an outbound takes a connection.
    fn outbound(&self, tag: &str) -> Effect {
        self.outbounds.get(tag).copied().unwrap_or(Effect::Process)
    }
}

/// Where a rule's action takes a connection. On a domain's walk the actions that only prepare
/// a connection go on, as the DNS answer cannot carry them.
fn effect(world: &World, action: &Action, domain_walk: bool) -> Effect {
    match action {
        Action::Route {
            outbound,
            options: route,
        } if *route == Default::default() && !outbound.is_empty() => world.outbound(outbound),
        Action::Bypass { options: route, .. } if *route == Default::default() => Effect::Kernel,
        Action::Reject(reject) => Effect::Block {
            drop: reject.method == RejectMethod::Drop,
        },
        Action::Sniff(_) => Effect::Continue,
        Action::RouteOptions(_) | Action::Resolve(_) | Action::HijackDns if domain_walk => {
            Effect::Continue
        }
        _ => Effect::Process,
    }
}

/// The port ranges between consecutive boundaries.
fn port_cells(bounds: &[u32]) -> Vec<(u16, u16)> {
    let mut starts: BTreeSet<u32> = bounds
        .iter()
        .copied()
        .filter(|&port| port <= u32::from(u16::MAX))
        .collect();
    starts.insert(0);
    let starts: Vec<u32> = starts.into_iter().collect();
    starts
        .iter()
        .enumerate()
        .map(|(index, &start)| {
            (
                start as u16,
                starts
                    .get(index + 1)
                    .map_or(u16::MAX, |&next| (next - 1) as u16),
            )
        })
        .collect()
}

/// The address ranges of one family between consecutive boundaries.
fn address_cells(family: Family, bounds: &[(IpAddr, Option<IpAddr>)]) -> Vec<(u128, u128)> {
    let mut starts: BTreeSet<u128> = BTreeSet::from([0]);
    for &(start, end) in bounds {
        if let Some(start) = family.value(start) {
            starts.insert(start);
        }
        if let Some(next) = end
            .and_then(|end| family.value(end))
            .and_then(|end| end.checked_add(1))
            .filter(|&next| next <= family.max())
        {
            starts.insert(next);
        }
    }
    let starts: Vec<u128> = starts.into_iter().collect();
    starts
        .iter()
        .enumerate()
        .map(|(index, &start)| {
            (
                start,
                starts.get(index + 1).map_or(family.max(), |&next| next - 1),
            )
        })
        .collect()
}

/// The rules of a configuration, ready to be walked without a connection.
struct Walker<'a> {
    compiled: &'a [crate::Compiled],
    effects: Vec<Effect>,
    last: Effect,
    evaluator: Evaluator<'a>,
}

impl<'a> Walker<'a> {
    fn new(
        world: &World,
        compiled: &'a [crate::Compiled],
        opaque: &'a HashSet<String>,
        domain_walk: bool,
    ) -> Walker<'a> {
        Walker {
            compiled,
            effects: compiled
                .iter()
                .map(|rule| effect(world, &rule.action, domain_walk))
                .collect(),
            last: world.last,
            evaluator: Evaluator { opaque },
        }
    }

    /// Every action the rules may take the probe to, ending with `last` when no rule surely
    /// matches. With `first`, stops at the first that is not the kernel.
    fn walk(&self, probe: &Probe<'_>, last: Effect, first: bool) -> Reached {
        let mut reached = Reached::default();
        for (index, rule) in self.compiled.iter().enumerate() {
            let effect = self.effects[index];
            if effect == Effect::Continue {
                continue;
            }
            let truth = self
                .evaluator
                .condition(&rule.condition, probe, Scope::default());
            if truth == Truth::False {
                continue;
            }
            reached.add(effect, Some(index), truth == Truth::True);
            if truth == Truth::True || (first && !reached.kernel_only()) {
                return reached;
            }
        }
        reached.add(last, None, true);
        reached
    }
}

fn router_rules(rules: &dyn Rules) -> Option<&[crate::Compiled]> {
    match rules
        .as_any()
        .and_then(|rules| rules.downcast_ref::<Router>())
    {
        Some(router) => Some(&router.rules),
        None if rules.is_empty() => Some(&[]),
        None => None,
    }
}

/// Counts what kept cells for the process, for the notes.
#[derive(Default)]
struct Causes {
    rules: BTreeMap<(usize, bool), usize>,
    last: usize,
}

impl Causes {
    fn count(&mut self, reached: &Reached) {
        match reached.cause {
            Some((Some(index), sure)) => *self.rules.entry((index, sure)).or_default() += 1,
            Some((None, _)) => self.last += 1,
            None => {}
        }
    }

    fn notes(&self, what: &str) -> Vec<String> {
        let mut notes: Vec<String> = self
            .rules
            .iter()
            .map(|(&(index, sure), cells)| {
                let how = if sure { "matches" } else { "may match" };
                format!("rule[{index}] {how} {cells} cell(s) and does not route them to the kernel: {what}")
            })
            .collect();
        if self.last > 0 {
            notes.push(format!(
                "the final outbound does not go to the kernel: {} cell(s) {what}",
                self.last
            ));
        }
        notes
    }
}

/// For each protocol, the destination ranges and the ports captured in each.
type Captured = Vec<(u8, Vec<Row>)>;

/// What `auto_nft` captures from connections that come to the inbound `inbound`, of a
/// configuration whose rules `rules` compiled.
pub fn capture(world: &World, rules: &dyn Rules, mode: Mode, inbound: &str) -> Capture {
    let opaque = HashSet::new();
    let everything = |note: String| {
        let elements = [Family::V4, Family::V6]
            .into_iter()
            .flat_map(|family| {
                let all = (family.address(0), family.address(family.max()));
                [TCP, UDP].map(|protocol| Range {
                    source: all,
                    destination: all,
                    protocol,
                    ports: (0, u16::MAX),
                })
            })
            .collect();
        Capture {
            elements,
            notes: vec![note],
        }
    };
    let Some(compiled) = router_rules(rules) else {
        return everything("the rules come from another router: everything is captured".into());
    };
    let fake = &world.fake;
    let mut bounds = Bounds {
        destinations: fake
            .iter()
            .map(|&(start, end)| (start, Some(end)))
            .collect(),
        ..Bounds::default()
    };
    for rule in compiled {
        collect_bounds(&rule.condition, Scope::default(), &opaque, &mut bounds);
    }
    let ports = port_cells(&bounds.ports);
    let walker = Walker::new(world, compiled, &opaque, false);
    let (domain, last) = match mode {
        Mode::Rules => (DomainProbe::Absent, Effect::Kernel),
        Mode::All => (DomainProbe::Unknown, walker.last),
    };
    let mut causes = Causes::default();
    let mut elements = Vec::new();
    for family in [Family::V4, Family::V6] {
        let destinations = address_cells(family, &bounds.destinations);
        let fake: Vec<(u128, u128)> = fake
            .iter()
            .filter_map(|&(start, end)| Some((family.value(start)?, family.value(end)?)))
            .collect();
        // Neighbouring sources that capture the same make one range.
        let mut sources: Vec<((u128, u128), Captured)> = Vec::new();
        for (source_start, source_end) in address_cells(family, &bounds.sources) {
            let mut captured: Captured = Vec::new();
            for protocol in [TCP, UDP] {
                let mut rows: Vec<Row> = Vec::new();
                for &(start, end) in &destinations {
                    let mut taken: Vec<(u16, u16)> = Vec::new();
                    if fake
                        .iter()
                        .any(|&(first, last)| (first..=last).contains(&start))
                    {
                        taken.push((0, u16::MAX));
                    } else {
                        for &range in &ports {
                            let probe = Probe {
                                address: Some(family.address(start)),
                                tcp: Some(protocol == TCP),
                                port: Some(range.0),
                                source: Some(family.address(source_start)),
                                domain,
                                inbound: Some(inbound),
                            };
                            let reached = walker.walk(&probe, last, true);
                            if reached.kernel_only() {
                                continue;
                            }
                            causes.count(&reached);
                            match taken.last_mut() {
                                Some(previous) if previous.1.checked_add(1) == Some(range.0) => {
                                    previous.1 = range.1
                                }
                                _ => taken.push(range),
                            }
                        }
                    }
                    match rows.last_mut() {
                        Some((addresses, same)) if *same == taken => addresses.1 = end,
                        _ => rows.push(((start, end), taken)),
                    }
                }
                captured.push((protocol, rows));
            }
            match sources.last_mut() {
                Some((range, same)) if *same == captured => range.1 = source_end,
                _ => sources.push(((source_start, source_end), captured)),
            }
        }
        for ((source_start, source_end), captured) in sources {
            let source = (family.address(source_start), family.address(source_end));
            for (protocol, rows) in captured {
                for ((start, end), taken) in rows {
                    let destination = (family.address(start), family.address(end));
                    elements.extend(taken.into_iter().map(|ports| Range {
                        source,
                        destination,
                        protocol,
                        ports,
                    }));
                }
            }
        }
    }
    let mut notes = causes.notes("they are captured");
    if !fake.is_empty() {
        notes.push("fake-ip ranges are captured on every port".to_string());
    }
    elements.sort();
    Capture { elements, notes }
}

/// The DNS answers `auto_nft` lets through with `fakeip_for_direct: false`: a domain the rules
/// surely send to the kernel gets its real addresses when none of them is captured.
pub struct Answers {
    rules: Arc<dyn Rules>,
    world: World,
    inbound: String,
    elements: Vec<Range>,
}

impl Answers {
    /// `None` when the rules come from another router, which this cannot walk: every labeled
    /// answer stays fake then.
    pub fn new(
        world: &World,
        rules: Arc<dyn Rules>,
        inbound: &str,
        capture: &Capture,
    ) -> Option<Answers> {
        router_rules(rules.as_ref())?;
        Some(Answers {
            rules,
            world: world.clone(),
            inbound: inbound.to_string(),
            elements: capture.elements.clone(),
        })
    }

    fn reached(&self, probe: &Probe<'_>) -> Reached {
        let opaque = HashSet::new();
        let compiled = router_rules(self.rules.as_ref()).unwrap_or(&[]);
        let walker = Walker::new(&self.world, compiled, &opaque, true);
        walker.walk(probe, walker.last, false)
    }

    fn probe<'a>(
        &'a self,
        domain: &'a str,
        address: Option<IpAddr>,
        source: Option<IpAddr>,
    ) -> Probe<'a> {
        Probe {
            address,
            tcp: None,
            port: None,
            source,
            domain: DomainProbe::Known(domain),
            inbound: Some(&self.inbound),
        }
    }
}

impl RealAnswers for Answers {
    /// Every path a rejection: the rejection. A rule that surely matches the domain and does not
    /// go to the kernel: fake. Otherwise the answer's addresses decide, each walked with the
    /// domain, which decides more than the domain alone with its address unknown.
    fn domain(&self, domain: &str, source: Option<IpAddr>) -> RealAnswer {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let reached = self.reached(&self.probe(&domain, None, source));
        match (
            reached.kernel || reached.process,
            reached.refuse,
            reached.drop,
        ) {
            (false, false, true) => RealAnswer::Drop,
            (false, true, _) => RealAnswer::Refuse,
            _ if matches!(reached.cause, Some((Some(_), true))) => RealAnswer::Fake,
            _ => RealAnswer::Real,
        }
    }

    fn address(&self, domain: &str, address: IpAddr, source: Option<IpAddr>) -> bool {
        let address = address.to_canonical();
        if self
            .elements
            .iter()
            .any(|range| range.holds(address, source))
        {
            return false;
        }
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        self.reached(&self.probe(&domain, Some(address), source))
            .kernel_only()
    }
}

#[cfg(all(test, feature = "rule-conditions"))]
mod tests {
    use super::*;
    use ours_api::Destination;
    use std::collections::HashMap;

    const OUTBOUNDS: &str = r#""outbounds": [{"type": "direct", "tag": "direct"}, {"type": "socks", "tag": "proxy", "server": "192.0.2.1", "server_port": 1080}]"#;

    /// An outbound of a sing-box configuration: its tag, its type and whether it sets anything.
    struct Configured {
        tag: String,
        kind: String,
        plain: bool,
    }

    fn configured(text: &str) -> Vec<Configured> {
        use ours_json::Value;
        let Value::Object(document) = ours_json::parse(text.as_bytes()).unwrap().value else {
            return Vec::new();
        };
        let Some(Value::Array(outbounds)) = document
            .into_iter()
            .find(|member| member.key == "outbounds")
            .map(|member| member.value.value)
        else {
            return Vec::new();
        };
        outbounds
            .iter()
            .map(|outbound| {
                let Value::Object(members) = &outbound.value else {
                    panic!("an outbound is an object")
                };
                let text = |key: &str| {
                    members
                        .iter()
                        .find(|member| member.key == key)
                        .and_then(|member| {
                            if let Value::String(text) = &member.value.value {
                                Some(text.clone())
                            } else {
                                None
                            }
                        })
                        .unwrap_or_default()
                };
                Configured {
                    tag: text("tag"),
                    kind: text("type"),
                    plain: members
                        .iter()
                        .all(|member| matches!(member.key.as_str(), "type" | "tag")),
                }
            })
            .collect()
    }

    /// The world of a sing-box configuration, as the outbounds built from it would answer.
    fn world(
        route: &RouteOptions,
        configured: &[Configured],
        dns: &ours_dns_types::options::DNSOptions,
    ) -> World {
        let dials_differently = route_dials_differently(Some(route));
        let effect = |outbound: &Configured| match outbound.kind.as_str() {
            "direct" if dials_differently.is_none() && outbound.plain => Effect::Kernel,
            "block" => Effect::Block { drop: false },
            _ => Effect::Process,
        };
        let mut outbounds: HashMap<String, Effect> = configured
            .iter()
            .map(|outbound| (outbound.tag.clone(), effect(outbound)))
            .collect();
        let implicit = if dials_differently.is_none() {
            Effect::Kernel
        } else {
            Effect::Process
        };
        if configured.is_empty() {
            outbounds.insert("direct".to_string(), implicit);
        }
        let last = match Some(route.r#final.as_str()).filter(|tag| !tag.is_empty()) {
            Some(tag) => outbounds.get(tag).copied().unwrap_or(Effect::Process),
            None => configured.first().map_or(implicit, effect),
        };
        let fake = ours_mod_dns::module::fake_ranges(dns);
        World {
            outbounds,
            last,
            fake,
        }
    }

    fn compiled(text: &str) -> (World, Arc<dyn Rules>) {
        let written: crate::options::RouteRules =
            ours_codec::section(text.as_bytes(), "route").unwrap();
        let cell = ours_api::DnsCell::new();
        let direct = ours_mod_direct::build(
            "direct",
            &Default::default(),
            0,
            &cell,
            &ours_mod_dial::Factory,
        )
        .unwrap();
        let tagged = HashMap::new();
        let outbounds = ours_api::Outbounds {
            tagged: &tagged,
            default: &direct,
        };
        let tls = ours_tls_options::Tls::new(
            ours_mod_tls::Certificates::new(None).expect("default certificate store"),
        );
        let cx = ours_api::Context {
            default_mark: 0,
            dns: &cell,
            services: &ours_api::Services::of(std::sync::Arc::new(tls)),
            host: None,
        };
        let mut rule_sets: HashMap<String, Arc<dyn ours_api::RuleSet>> = HashMap::new();
        for rule_set in &written.rule_set {
            let tag = rule_set.tag.iter().next().unwrap().clone();
            rule_sets.insert(
                tag.clone(),
                crate::build_from_options(&tag, rule_set, &outbounds, &cx).unwrap(),
            );
        }
        let rules = crate::compile(&written.rules, &rule_sets).unwrap();
        let configured = configured(text);
        let dns: ours_dns_types::options::DNSOptions =
            ours_codec::section(text.as_bytes(), "dns").unwrap();
        (world(&written.options, &configured, &dns), rules)
    }

    const FAKE: &str =
        r#""dns": {"servers": [{"type": "fakeip", "tag": "f", "inet4_range": "198.18.0.0/15"}]}"#;

    fn captured(text: &str, mode: Mode) -> Vec<String> {
        let (options, rules) = compiled(text);
        let capture = capture(&options, rules.as_ref(), mode, "tproxy");
        capture
            .elements
            .iter()
            .map(|range| {
                let protocol = if range.protocol == TCP { "tcp" } else { "udp" };
                let span = |(first, last): (IpAddr, IpAddr)| {
                    if first == last {
                        first.to_string()
                    } else {
                        format!("{first}-{last}")
                    }
                };
                format!(
                    "{} {} {protocol} {}-{}",
                    span(range.source),
                    span(range.destination),
                    range.ports.0,
                    range.ports.1
                )
            })
            .collect()
    }

    fn with_fake(rules: &str, last: &str) -> String {
        format!(r#"{{{FAKE}, {OUTBOUNDS}, "route": {{"rules": [{rules}], "final": "{last}"}}}}"#)
    }

    const ANY4: &str = "0.0.0.0-255.255.255.255";
    const ANY6: &str = "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";

    #[test]
    fn rules_capture_fake_ip_and_what_may_leave_the_kernel() {
        // A domain rule is false for a real address, the final outbound is the kernel's.
        let text = with_fake(
            r#"{"domain_suffix": "example.com", "outbound": "proxy"}, {"ip_cidr": "203.0.113.0/24", "port": 443, "outbound": "proxy"}"#,
            "proxy",
        );
        assert_eq!(
            captured(&text, Mode::Rules),
            [
                format!("{ANY4} 198.18.0.0-198.19.255.255 tcp 0-65535"),
                format!("{ANY4} 198.18.0.0-198.19.255.255 udp 0-65535"),
                format!("{ANY4} 203.0.113.0-203.0.113.255 tcp 443-443"),
                format!("{ANY4} 203.0.113.0-203.0.113.255 udp 443-443"),
            ]
        );
    }

    #[test]
    fn all_captures_what_is_not_surely_the_kernel() {
        let text = with_fake(
            r#"{"ip_cidr": "10.0.0.0/8", "outbound": "direct"}, {"domain_suffix": "example.com", "outbound": "proxy"}"#,
            "direct",
        );
        assert_eq!(
            captured(&text, Mode::All),
            [
                format!("{ANY4} 0.0.0.0-9.255.255.255 tcp 0-65535"),
                format!("{ANY4} 0.0.0.0-9.255.255.255 udp 0-65535"),
                format!("{ANY4} 11.0.0.0-255.255.255.255 tcp 0-65535"),
                format!("{ANY4} 11.0.0.0-255.255.255.255 udp 0-65535"),
                format!("{ANY6} {ANY6} tcp 0-65535"),
                format!("{ANY6} {ANY6} udp 0-65535"),
            ]
        );
        assert_eq!(
            captured(&text, Mode::Rules).len(),
            2,
            "only the fake-ip range"
        );
    }

    #[test]
    fn a_direct_rule_before_a_wider_proxy_one_is_left_out() {
        let text = with_fake(
            r#"{"ip_cidr": "10.0.0.0/8", "outbound": "direct"}, {"ip_cidr": "0.0.0.0/0", "outbound": "proxy"}"#,
            "direct",
        );
        assert_eq!(
            captured(&text, Mode::Rules),
            [
                format!("{ANY4} 0.0.0.0-9.255.255.255 tcp 0-65535"),
                format!("{ANY4} 0.0.0.0-9.255.255.255 udp 0-65535"),
                format!("{ANY4} 11.0.0.0-255.255.255.255 tcp 0-65535"),
                format!("{ANY4} 11.0.0.0-255.255.255.255 udp 0-65535"),
            ]
        );
    }

    #[test]
    fn the_inbound_and_the_source_are_decided() {
        // The rule the DNS listener adds names another inbound: it captures nothing here.
        let text = with_fake(
            r#"{"inbound": ["dns"], "action": "hijack-dns"}, {"source_ip_cidr": "192.168.1.50", "outbound": "proxy"}"#,
            "direct",
        );
        assert_eq!(
            captured(&text, Mode::Rules),
            [
                "0.0.0.0-192.168.1.49 198.18.0.0-198.19.255.255 tcp 0-65535",
                "0.0.0.0-192.168.1.49 198.18.0.0-198.19.255.255 udp 0-65535",
                "192.168.1.50 0.0.0.0-255.255.255.255 tcp 0-65535",
                "192.168.1.50 0.0.0.0-255.255.255.255 udp 0-65535",
                "192.168.1.51-255.255.255.255 198.18.0.0-198.19.255.255 tcp 0-65535",
                "192.168.1.51-255.255.255.255 198.18.0.0-198.19.255.255 udp 0-65535",
            ]
        );
    }

    fn answers(text: &str) -> Answers {
        let (options, rules) = compiled(text);
        let capture = capture(&options, rules.as_ref(), Mode::Rules, "tproxy");
        Answers::new(&options, rules, "tproxy", &capture).unwrap()
    }

    #[test]
    fn a_domain_gets_a_real_answer_only_when_every_path_is_the_kernel() {
        let text = with_fake(
            r#"{"domain_suffix": "blocked.example", "action": "reject"}, {"domain_suffix": "dropped.example", "action": "reject", "method": "drop"},
               {"domain_suffix": "proxied.example", "outbound": "proxy"}, {"ip_cidr": "203.0.113.0/24", "outbound": "proxy"}"#,
            "direct",
        );
        let real = answers(&text);
        assert_eq!(real.domain("blocked.example.", None), RealAnswer::Refuse);
        assert_eq!(real.domain("dropped.example", None), RealAnswer::Drop);
        assert_eq!(real.domain("www.proxied.example", None), RealAnswer::Fake);
        // An address rule may match: the addresses decide.
        assert_eq!(real.domain("direct.example", None), RealAnswer::Real);
        assert!(real.address("direct.example", "198.51.100.1".parse().unwrap(), None));
        assert!(!real.address("direct.example", "203.0.113.9".parse().unwrap(), None));
        let text = with_fake(
            r#"{"domain_suffix": "proxied.example", "outbound": "proxy"}"#,
            "direct",
        );
        assert_eq!(
            answers(&text).domain("direct.example", None),
            RealAnswer::Real
        );
    }

    /// Only a plain `direct` and a plain `bypass` go to the kernel: whatever else an action asks
    /// for, the kernel would not do.
    #[test]
    fn what_each_action_captures() {
        for (action, captured_too) in [
            (r#""outbound": "direct""#, false),
            (r#""outbound": "direct", "override_port": 80"#, true),
            (r#""outbound": "direct", "udp": {"connect": true}"#, true),
            (r#""outbound": "proxy""#, true),
            (r#""action": "bypass""#, false),
            (r#""action": "bypass", "override_port": 80"#, true),
            (r#""action": "sniff""#, false),
            (r#""action": "reject""#, true),
            (r#""action": "reject", "method": "drop""#, true),
            (r#""action": "hijack-dns""#, true),
            (r#""action": "resolve""#, true),
            (r#""action": "route-options", "override_port": 80"#, true),
        ] {
            let text = with_fake(
                &format!(r#"{{"ip_cidr": "203.0.113.0/24", {action}}}"#),
                "direct",
            );
            let ranges = captured(&text, Mode::Rules);
            let taken = ranges.iter().any(|range| range.contains("203.0.113.0"));
            assert_eq!(taken, captured_too, "{action}: {ranges:?}");
        }
        // Sniffing only looks: the rule after it decides.
        let text = with_fake(
            r#"{"action": "sniff"}, {"ip_cidr": "203.0.113.0/24", "outbound": "proxy"}"#,
            "direct",
        );
        assert_eq!(captured(&text, Mode::Rules).len(), 4);
    }

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }

        fn pick<'a>(&mut self, of: &[&'a str]) -> &'a str {
            of[self.below(of.len())]
        }
    }

    const NETS: &[&str] = &[
        "10.0.0.0/8",
        "10.1.2.0/24",
        "203.0.113.7",
        "0.0.0.0/1",
        "2001:db8::/32",
        "::/0",
    ];

    /// Conditions a cell decides, and with `domains` some that it does not.
    fn condition(rng: &mut Rng, domains: bool, depth: usize) -> String {
        if depth < 2 && rng.below(5) == 0 {
            let rules: Vec<String> = (0..1 + rng.below(3))
                .map(|_| condition(rng, domains, depth + 1))
                .collect();
            return format!(
                r#""type": "logical", "mode": "{}", "invert": {}, "rules": [{{{}}}]"#,
                rng.pick(&["and", "or"]),
                rng.below(3) == 0,
                rules.join("}, {")
            );
        }
        let mut fields = vec![format!(r#""invert": {}"#, rng.below(3) == 0)];
        while fields.len() < 2 {
            for kind in 0..if domains { 9 } else { 8 } {
                if rng.below(5) != 0 {
                    continue;
                }
                fields.push(match kind {
                    0 => format!(r#""ip_cidr": "{}""#, rng.pick(NETS)),
                    1 => format!(r#""source_ip_cidr": "{}""#, rng.pick(NETS)),
                    2 => format!(r#""port": {}"#, rng.pick(&["53", "443", "65535"])),
                    3 => format!(r#""port_range": "{}""#, rng.pick(&["50:60", "443:", ":80"])),
                    4 => format!(r#""network": "{}""#, rng.pick(&["tcp", "udp"])),
                    5 => r#""ip_is_private": true"#.to_string(),
                    6 => format!(r#""inbound": "{}""#, rng.pick(&["tproxy", "dns"])),
                    7 if depth == 0 => {
                        format!(
                            r#""rule_set": "{}", "rule_set_ip_cidr_match_source": {}"#,
                            rng.pick(&["one", "several"]),
                            rng.below(2) == 0
                        )
                    }
                    7 => continue,
                    _ => format!(
                        r#""domain_suffix": "{}""#,
                        rng.pick(&["example.com", "example.org"])
                    ),
                });
            }
        }
        fields.join(", ")
    }

    fn metadata(rng: &mut Rng, domain: Option<&str>) -> ours_api::Metadata {
        const V4: &[&str] = &[
            "9.255.255.255",
            "10.0.0.0",
            "10.1.1.255",
            "10.1.2.0",
            "10.1.2.255",
            "10.1.3.0",
            "11.0.0.0",
            "127.255.255.255",
            "128.0.0.0",
            "198.18.0.1",
            "203.0.113.6",
            "203.0.113.7",
            "203.0.113.8",
        ];
        const V6: &[&str] = &[
            "::2",
            "2001:db7:ffff::1",
            "2001:db8::",
            "2001:db9::",
            "fd00::1",
        ];
        const PORTS: &[&str] = &[
            "0", "49", "50", "53", "54", "60", "61", "80", "81", "442", "443", "444", "65534",
            "65535",
        ];
        let addresses = if rng.below(3) == 0 { V6 } else { V4 };
        let mut socket = || {
            std::net::SocketAddr::new(
                rng.pick(addresses).parse().unwrap(),
                rng.pick(PORTS).parse().unwrap(),
            )
        };
        let (source, destination) = (socket(), socket());
        let network = [ours_api::Network::Tcp, ours_api::Network::Udp][rng.below(2)];
        let mut metadata = ours_api::Metadata::new(
            "tproxy".into(),
            "tproxy",
            network,
            source,
            destination.into(),
        );
        metadata.learn().domain = domain.map(Into::into);
        metadata
    }

    /// What the rules take to the process is captured, whatever the rules: a connection left out
    /// goes around the proxy. Where its domain is known to be absent, nothing else is.
    #[test]
    fn what_is_captured_is_what_the_rules_take_to_the_process() {
        use ours_route_api::walk::{Decision, walk};
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for round in 0..1000 {
            let all = round % 2 == 1;
            let (mode, last) = match all {
                true => (Mode::All, rng.pick(&["direct", "proxy"])),
                false => (Mode::Rules, "direct"),
            };
            let headless = |rng: &mut Rng| loop {
                let rule = condition(rng, all, 1);
                if !rule.contains("inbound") && !rule.contains("ip_is_private") {
                    return format!("{{{rule}}}");
                }
            };
            let sets = format!(
                r#"[{{"tag": "one", "rules": [{}]}}, {{"tag": "several", "rules": [{}, {}]}}]"#,
                headless(&mut rng),
                headless(&mut rng),
                headless(&mut rng)
            );
            let rules: Vec<String> = (0..1 + rng.below(5))
                .map(|_| {
                    let conditions = condition(&mut rng, all, 0);
                    let outbound = rng.pick(&["direct", "proxy"]);
                    format!(r#"{{{conditions}, "outbound": "{outbound}"}}"#)
                })
                .collect();
            let text = format!(
                r#"{{{FAKE}, {OUTBOUNDS}, "route": {{"rule_set": {sets}, "rules": [{}], "final": "{last}"}}}}"#,
                rules.join(", ")
            );
            let (world, compiled) = compiled(&text);
            let captured = capture(&world, compiled.as_ref(), mode, "tproxy").elements;
            for _ in 0..60 {
                let domain = all.then(|| rng.pick(&["a.example.com", "example.org", "b.test"]));
                let metadata = metadata(&mut rng, domain);
                let Destination::Socket(to) = metadata.destination else {
                    unreachable!()
                };
                let decided = match walk(compiled.as_ref(), &metadata, None).0 {
                    Decision::Outbound(tag) => tag == "proxy",
                    Decision::Default => last == "proxy",
                    other => panic!("{other:?}"),
                };
                let protocol = match metadata.network {
                    ours_api::Network::Tcp => TCP,
                    ours_api::Network::Udp => UDP,
                };
                let held = captured.iter().any(|range| {
                    range.protocol == protocol
                        && (range.ports.0..=range.ports.1).contains(&to.port())
                        && range.holds(to.ip(), Some(metadata.source.ip()))
                });
                let fake = to.ip() == IpAddr::from([198, 18, 0, 1]);
                let wanted = decided || fake;
                assert!(
                    held == wanted || (all && held),
                    "{mode:?} captures {held}, the rules want {wanted}: {:?} {} -> {to} {domain:?}\n{text}",
                    metadata.network,
                    metadata.source
                );
            }
        }
    }
}
