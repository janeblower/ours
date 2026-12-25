//! Groups of outbounds: a person's choice kept across runs, or one made by probing, of one
//! member or of several the connections are shared among.
#![forbid(unsafe_code)]
mod interrupt;
pub mod options;
#[cfg(feature = "probe")]
mod probe;
#[cfg(not(feature = "probe"))]
#[path = "probe_disabled.rs"]
mod probe;
mod spread;
use interrupt::{Epoch, PinnedEpoch, Signal};
use options::{Automatic, GroupOptions, Rank};
use ours_api::{BoxFuture, DialTable, Metadata, Network, Outbound, PacketConn, Stream};
use ours_api::{lock, read, write};
use ours_tls_options::Tls;
use spread::Spreader;
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::{oneshot, watch};
/// The last completed URL probe delay, in milliseconds; None means unavailable.
pub type Delays = BTreeMap<String, Option<u16>>;
#[derive(Clone)]
pub(crate) struct Test {
    #[cfg(feature = "probe")]
    url: ours_http::Url,
    #[cfg(feature = "probe")]
    interval: Duration,
    idle: Duration,
    ranking: Ranking,
    /// What a member outside the choice must be sooner by, in milliseconds.
    #[cfg_attr(
        not(feature = "probe"),
        allow(dead_code, reason = "only the prober reads it")
    )]
    tolerance: u16,
    /// Probes in a row a member that failed must answer.
    recovery: u16,
    /// How many of the best members are chosen.
    #[cfg_attr(
        not(feature = "probe"),
        allow(dead_code, reason = "only the prober reads it")
    )]
    pick: usize,
}
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Ranking {
    Order,
    Delay,
    Stable { samples: usize, max_failures: u8 },
}
#[derive(Default)]
pub(crate) struct Health {
    failed: bool,
    successes: u16,
    /// The last probes, the newest last; as many as the ranking reads.
    #[cfg_attr(
        not(feature = "probe"),
        allow(dead_code, reason = "only the prober reads it")
    )]
    history: VecDeque<Option<u16>>,
}
/// The member chosen by hand that the configuration no longer has, and what of it is to be logged
/// once the group starts: a group is built for a preview too.
#[derive(Default)]
struct Lost {
    member: Option<String>,
    /// The group before this one said the same.
    told: bool,
    back: bool,
}
/// The members connections go to now, the best first.
#[derive(Clone)]
struct Selected {
    tcp: Vec<String>,
    udp: Vec<String>,
}
pub(crate) struct Inner {
    tag: String,
    rank: &'static str,
    /// The `default` of a group chosen by hand, as written.
    default: String,
    tags: Vec<String>,
    test: Option<Test>,
    spread: Spreader,
    interrupt: bool,
    selected: RwLock<Selected>,
    table: RwLock<Weak<DialTable>>,
    cache: Mutex<Option<Arc<dyn ours_api::cache::Cache>>>,
    restored: AtomicBool,
    persistent_tag: AtomicBool,
    manual_choice: AtomicBool,
    epoch: Arc<Epoch>,
    #[cfg_attr(
        not(feature = "probe"),
        allow(dead_code, reason = "only the prober reads it")
    )]
    tls: Tls,
    delays: Mutex<Delays>,
    /// The members the probe running now still waits for.
    pending: Mutex<Vec<String>>,
    probed: Mutex<Option<SystemTime>>,
    lost: Mutex<Lost>,
    health: Mutex<BTreeMap<String, Health>>,
    started: AtomicBool,
    active: AtomicBool,
    stop: watch::Sender<bool>,
    last_active: Mutex<Instant>,
    next: Mutex<Instant>,
    #[cfg_attr(
        not(feature = "probe"),
        allow(dead_code, reason = "only the prober reads it")
    )]
    probing: AtomicBool,
    #[cfg_attr(
        not(feature = "probe"),
        allow(dead_code, reason = "only the prober reads it")
    )]
    waiters: Mutex<Vec<oneshot::Sender<Result<Delays, String>>>>,
    prober: Option<Arc<probe::Prober>>,
}
/// A group of configured outbounds, resolved through the instance's current committed table.
pub struct Group {
    inner: Arc<Inner>,
}
#[cfg(feature = "probe")]
fn duration(value: ours_codec::types::Duration, default: Duration) -> Result<Duration, String> {
    let n =
        u64::try_from(value.as_nanos()).map_err(|_| "negative or overflowing probe duration")?;
    Ok(if n == 0 {
        default
    } else {
        Duration::from_nanos(n)
    })
}
/// A group without members is one whose subscriptions have no server now: it refuses new
/// connections until a reload gives it some.
fn tags(tags: &[String], allow_empty: bool) -> Result<(), String> {
    if tags.is_empty() && !allow_empty {
        return Err("`members` is empty".into());
    }
    let mut known = std::collections::HashSet::new();
    for tag in tags {
        if tag.is_empty() {
            return Err("empty outbound tag".into());
        }
        if !known.insert(tag) {
            return Err(format!("duplicate tag: {tag}"));
        }
    }
    Ok(())
}
impl Group {
    pub fn set_table(&self, table: &Arc<DialTable>) {
        *write(&self.inner.table) = Arc::downgrade(table);
    }

    /// Builds a group without opening connections; `start` registers one that probes with the
    /// prober.
    pub fn new(tag: &str, options: &GroupOptions, tls: &Tls) -> Result<Arc<Self>, String> {
        tags(&options.outbounds, options.allow_empty)?;
        let (automatic, ranking) = match &options.rank {
            Rank::Manual(manual) => {
                let selected = if manual.default.is_empty() {
                    options.outbounds.first().map_or("", String::as_str)
                } else {
                    &manual.default
                };
                if !options.outbounds.is_empty()
                    && !options.outbounds.iter().any(|tag| tag == selected)
                {
                    return Err(format!("default `{selected}` is not a member"));
                }
                let chosen: Vec<String> = Some(selected.to_string())
                    .filter(|tag| !tag.is_empty())
                    .into_iter()
                    .collect();
                return Ok(Self::build(
                    tag,
                    options,
                    &manual.default,
                    chosen,
                    None,
                    Spreader::first(),
                    tls,
                    None,
                ));
            }
            Rank::Order(automatic) => (automatic, Ranking::Order),
            Rank::Delay(automatic) => (automatic, Ranking::Delay),
            Rank::Stable(stable) => {
                let max_failures = stable
                    .max_failures
                    .unwrap_or(ours_config::defaults::GROUP_MAX_FAILURES);
                if max_failures > 100 {
                    return Err("max_failures: a share in percent, up to 100".into());
                }
                let samples = if stable.samples == 0 {
                    ours_config::defaults::GROUP_SAMPLES
                } else {
                    stable.samples
                };
                (
                    &stable.automatic,
                    Ranking::Stable {
                        samples: usize::from(samples),
                        max_failures,
                    },
                )
            }
        };
        Self::tested(tag, options, automatic, ranking, tls)
    }
    #[cfg(not(feature = "probe"))]
    fn tested(
        _: &str,
        options: &GroupOptions,
        _: &Automatic,
        _: Ranking,
        _: &Tls,
    ) -> Result<Arc<Self>, String> {
        Err(format!(
            "rank {}: probing is not built in (feature `group-probe`)",
            options.rank.name()
        ))
    }
    #[cfg(feature = "probe")]
    fn tested(
        tag: &str,
        options: &GroupOptions,
        automatic: &Automatic,
        ranking: Ranking,
        tls: &Tls,
    ) -> Result<Arc<Self>, String> {
        use ours_config::defaults;
        let probe = automatic.probe.clone().unwrap_or_default();
        let interval = duration(
            probe.interval,
            Duration::from_secs(defaults::GROUP_TEST_INTERVAL_SECS),
        )?;
        let idle = duration(
            probe.idle_timeout,
            Duration::from_secs(defaults::GROUP_IDLE_TIMEOUT_SECS),
        )?;
        if interval > idle {
            return Err("interval must be less or equal than idle_timeout".into());
        }
        let url = ours_http::Url::parse(if probe.url.is_empty() {
            defaults::GROUP_TEST_URL
        } else {
            &probe.url
        })?;
        if url.https {
            tls.require_available()?;
        }
        let pick = match automatic.pick {
            options::Pick::Count(count) => usize::from(count),
            options::Pick::All => usize::MAX,
        };
        // A member that failed comes back at once where the delay ranks it anyway, and after a
        // few answers where its place in the order would take the traffic back.
        let recovery = match (probe.recovery, ranking) {
            (0, Ranking::Order) => defaults::FALLBACK_RECOVERY_SUCCESSES,
            (0, _) => 1,
            (recovery, _) => recovery,
        };
        let test = Test {
            url,
            interval,
            idle,
            ranking,
            tolerance: if probe.tolerance == 0 {
                defaults::GROUP_TOLERANCE_MS
            } else {
                probe.tolerance
            },
            recovery,
            pick,
        };
        // Until the first probe an order knows no member that answers and tries the first one on
        // trust; the others take the first ones as chosen.
        let chosen: Vec<String> = if ranking == Ranking::Order {
            Vec::new()
        } else {
            options.outbounds.iter().take(pick).cloned().collect()
        };
        Ok(Self::build(
            tag,
            options,
            "",
            chosen,
            Some(test),
            Spreader::new(automatic.spread, pick),
            tls,
            Some(probe::Prober::get()?),
        ))
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "the two ways to build a group meet here"
    )]
    fn build(
        tag: &str,
        options: &GroupOptions,
        default: &str,
        chosen: Vec<String>,
        test: Option<Test>,
        spread: Spreader,
        tls: &Tls,
        prober: Option<Arc<probe::Prober>>,
    ) -> Arc<Self> {
        let (stop, _) = watch::channel(false);
        Arc::new(Self {
            inner: Arc::new(Inner {
                tag: tag.into(),
                rank: options.rank.name(),
                default: default.into(),
                tags: options.outbounds.clone(),
                test,
                spread,
                interrupt: options.interrupt_exist_connections,
                selected: RwLock::new(Selected {
                    tcp: chosen.clone(),
                    udp: chosen,
                }),
                table: RwLock::new(Weak::new()),
                cache: Mutex::new(None),
                restored: AtomicBool::new(false),
                persistent_tag: AtomicBool::new(!tag.is_empty()),
                manual_choice: AtomicBool::new(false),
                epoch: Epoch::new(),
                tls: tls.clone(),
                delays: Mutex::new(BTreeMap::new()),
                pending: Mutex::default(),
                probed: Mutex::default(),
                lost: Mutex::default(),
                health: Mutex::new(BTreeMap::new()),
                started: AtomicBool::new(false),
                active: AtomicBool::new(true),
                stop,
                last_active: Mutex::new(Instant::now()),
                next: Mutex::new(Instant::now()),
                probing: AtomicBool::new(false),
                waiters: Mutex::new(Vec::new()),
                prober,
            }),
        })
    }
    /// Requests a fresh check through the same global prober, joining a check already in flight.
    pub async fn probe_once(&self) -> Result<Delays, String> {
        // A group chosen by hand has none of its own: it probes only when asked.
        let prober = match &self.inner.prober {
            Some(prober) => Arc::clone(prober),
            None => probe::Prober::get()?,
        };
        prober.check(Arc::downgrade(&self.inner)).await
    }
    /// Marks whether the configuration supplied a tag, rather than an automatic numeric ID.
    pub fn set_persistent_tag(&self, configured: bool) {
        self.inner
            .persistent_tag
            .store(configured, Ordering::Release);
    }
    pub fn delays(&self) -> Delays {
        lock(&self.inner.delays).clone()
    }
    /// The best of the members connections of `network` go to now; empty for none.
    pub fn selected_for(&self, network: Network) -> String {
        self.chosen_for(network)
            .into_iter()
            .next()
            .unwrap_or_default()
    }
    /// The members connections of `network` go to now, the best first.
    pub fn chosen_for(&self, network: Network) -> Vec<String> {
        let selected = read(&self.inner.selected);
        match network {
            Network::Tcp => selected.tcp.clone(),
            Network::Udp => selected.udp.clone(),
        }
    }
}
impl Inner {
    /// Says what a reload did to a choice made by hand.
    fn announce(&self) {
        let Some(selected) = read(&self.selected).tcp.first().cloned() else {
            return;
        };
        let lost = lock(&self.lost);
        let tag = &self.tag;
        if lost.told {
            return;
        }
        if let Some(gone) = &lost.member {
            tracing::warn!("group `{tag}`: the selected `{gone}` is gone, `{selected}` works");
        } else if lost.back {
            tracing::info!("group `{tag}`: the selected `{selected}` is back");
        }
    }
    /// Whether the members are taken in the order written: no member that answers is no member.
    fn is_ordered(&self) -> bool {
        self.test
            .as_ref()
            .is_some_and(|test| test.ranking == Ranking::Order)
    }
    /// Whether a member is tried on trust when the probes chose none: before the first probe, or
    /// after one that found every member down, refusing would outlast a short outage.
    fn guesses(&self) -> bool {
        self.test.is_some()
    }
    fn member(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
        read(&self.table).upgrade()?.get(tag)
    }
    fn touch(&self) {
        let mut active = lock(&self.last_active);
        let idle = self
            .test
            .as_ref()
            .is_some_and(|test| active.elapsed() > test.idle);
        *active = Instant::now();
        if idle {
            if let Some(test) = &self.test {
                for health in lock(&self.health).values_mut() {
                    if health.failed && health.successes < test.recovery {
                        health.successes = 0;
                    }
                }
            }
            *lock(&self.next) = Instant::now();
            if let Some(p) = &self.prober {
                p.wake();
            }
        }
    }
    fn target(&self, metadata: &Metadata) -> io::Result<(Arc<dyn Outbound>, Option<Signal>)> {
        self.touch();
        if !self.active.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "outbound group is closed",
            ));
        }
        let (outbound, epoch) = self.pick(metadata, |tag| self.member(tag)).ok_or_else(|| {
            io::Error::new(
                if self.is_ordered() {
                    io::ErrorKind::NotConnected
                } else {
                    io::ErrorKind::Unsupported
                },
                if self.is_ordered() {
                    "no available outbound in group"
                } else {
                    "missing supported outbound in group"
                },
            )
        })?;
        Ok((outbound, epoch.map(PinnedEpoch::subscribe)))
    }

    /// The member the selection picks for `metadata`, or when it has none and the group may
    /// guess, the first that takes its network; `resolve` finds a member by its tag. With it, when
    /// a change of the selection interrupts, the epoch it was picked in: read under the same lock,
    /// or a change in between would leave the connection on the previous member.
    fn pick(
        &self,
        metadata: &Metadata,
        resolve: impl Fn(&str) -> Option<Arc<dyn Outbound>>,
    ) -> Option<(Arc<dyn Outbound>, Option<PinnedEpoch>)> {
        let network = metadata.network;
        let usable = |tag: &str| resolve(tag).filter(|member| member.supports(network));
        let selected = read(&self.selected);
        let chosen = match network {
            Network::Tcp => &selected.tcp,
            Network::Udp => &selected.udp,
        };
        let member = self
            .spread
            .choose(chosen, Some(metadata))
            .and_then(|tag| usable(tag))
            .or_else(|| {
                self.guesses()
                    .then(|| self.tags.iter().find_map(|tag| usable(tag)))
                    .flatten()
            })?;
        Some((member, self.interrupt.then(|| self.epoch.pin())))
    }
    fn update(&self, tcp: Vec<String>, udp: Vec<String>) {
        let mut selected = write(&self.selected);
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        if selected.tcp == tcp && selected.udp == udp {
            return;
        }
        *selected = Selected { tcp, udp };
        if self.interrupt {
            self.epoch.switch();
        }
    }
}
impl ours_api::adapter::Group for Group {
    fn probe_once(&self) -> BoxFuture<'_, Result<ours_api::adapter::ProbeDelays, String>> {
        Box::pin(async move { Ok(Group::probe_once(self).await?.into_iter().collect()) })
    }
    fn probe_delays(&self) -> Vec<(String, Option<u16>)> {
        self.delays().into_iter().collect()
    }
    fn configured_selection(&self) -> Option<&str> {
        self.inner
            .test
            .is_none()
            .then_some(self.inner.default.as_str())
    }
    fn selection_is_manual(&self) -> bool {
        self.inner.manual_choice.load(Ordering::Acquire)
    }
    fn inherit_selection(&self, previous: &dyn ours_api::adapter::Group) {
        if self.configured_selection().is_none()
            || self.configured_selection() != previous.configured_selection()
        {
            return;
        }
        let gone = previous.gone();
        let chosen = previous.selection_is_manual().then(|| previous.selected());
        let Some(tag) = gone.clone().or_else(|| chosen.flatten()) else {
            return;
        };
        if self.inner.tags.contains(&tag) {
            self.inner.update(vec![tag.clone()], vec![tag]);
            self.inner.manual_choice.store(true, Ordering::Release);
            lock(&self.inner.lost).back = gone.is_some();
        } else {
            *lock(&self.inner.lost) = Lost {
                told: gone.is_some() && !previous.members().is_empty(),
                member: Some(tag),
                back: false,
            };
        }
    }
    fn pending(&self) -> Vec<String> {
        lock(&self.inner.pending).clone()
    }
    fn probed(&self) -> Option<SystemTime> {
        *lock(&self.inner.probed)
    }
    fn gone(&self) -> Option<String> {
        lock(&self.inner.lost).member.clone()
    }
    fn selected_for(&self, network: Network) -> Option<String> {
        let tag = Group::selected_for(self, network);
        (!tag.is_empty()).then_some(tag)
    }
    fn chosen_for(&self, network: Network) -> Vec<String> {
        Group::chosen_for(self, network)
    }
    fn resolve_group(
        &self,
        table: &std::collections::HashMap<String, Arc<dyn Outbound>>,
        metadata: &Metadata,
    ) -> Arc<dyn Outbound> {
        self.inner.touch();
        let resolve = |tag: &str| {
            let member = table.get(tag)?;
            Some(member.as_group().map_or_else(
                || Arc::clone(member),
                |group| group.resolve_group(table, metadata),
            ))
        };
        let (member, epoch) = self.inner.pick(metadata, resolve).unwrap_or_else(|| {
            let unavailable = Unavailable {
                tag: self.inner.tag.clone(),
                fallback: self.inner.is_ordered(),
            };
            (Arc::new(unavailable), None)
        });
        Arc::new(Pinned {
            tag: self.inner.tag.clone(),
            kind: self.kind(),
            member,
            epoch,
        })
    }
    fn selected(&self) -> Option<String> {
        let selected = self.selected_for(Network::Tcp);
        if self.inner.is_ordered() && selected.is_empty() {
            None
        } else {
            Some(selected)
        }
    }
    fn members(&self) -> Vec<String> {
        self.inner.tags.clone()
    }
    fn select(&self, tag: &str) -> Result<(), String> {
        if self.inner.test.is_some() {
            return Err(format!("the group chooses by {} itself", self.inner.rank));
        }
        if !self.inner.tags.iter().any(|t| t == tag) {
            return Err(format!("outbound not found in group: {tag}"));
        }
        let mut selected = write(&self.inner.selected);
        if !self.inner.active.load(Ordering::Acquire) {
            return Err("outbound group is closed".into());
        }
        let chosen = vec![tag.to_string()];
        let changed = selected.tcp != chosen || selected.udp != chosen;
        selected.tcp = chosen.clone();
        selected.udp = chosen;
        let replaced = lock(&self.inner.lost).member.take().is_some();
        if !changed && !replaced {
            return Ok(());
        }
        self.inner.manual_choice.store(true, Ordering::Release);
        if self.inner.interrupt && changed {
            self.inner.epoch.switch();
        }
        if self.inner.persistent_tag.load(Ordering::Acquire)
            && let Some(cache) = &*lock(&self.inner.cache)
        {
            cache.store_selected(&self.inner.tag, tag);
        }
        Ok(())
    }
}

impl Outbound for Group {
    fn as_group(&self) -> Option<&dyn ours_api::adapter::Group> {
        Some(self)
    }

    /// How the group ranks its members: what tells one group from another to who looks at them.
    fn kind(&self) -> &'static str {
        self.inner.rank
    }
    fn tag(&self) -> &str {
        &self.inner.tag
    }
    fn supports(&self, network: Network) -> bool {
        if self.inner.test.is_some() {
            self.inner
                .tags
                .iter()
                .any(|t| self.inner.member(t).is_some_and(|o| o.supports(network)))
        } else {
            self.inner
                .member(&self.selected_for(network))
                .is_some_and(|o| o.supports(network))
        }
    }
    fn multiplex(&self) -> bool {
        self.inner
            .member(&self.selected_for(Network::Tcp))
            .is_some_and(|o| o.multiplex())
    }
    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            let (outbound, signal) = self.inner.target(metadata)?;
            if let Some(mut signal) = signal {
                let stream = tokio::select! {result=outbound.connect_stream(metadata)=>result?,_=std::future::poll_fn(|cx|signal.poll(cx))=>return Err(interrupt::interrupted())};
                Ok(signal.stream(stream))
            } else {
                outbound.connect_stream(metadata).await
            }
        })
    }
    fn connect_packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async move {
            let (outbound, signal) = self.inner.target(metadata)?;
            if let Some(mut signal) = signal {
                let conn = tokio::select! {result=outbound.connect_packet(metadata)=>result?,_=std::future::poll_fn(|cx|signal.poll(cx))=>return Err(interrupt::interrupted())};
                Ok(signal.packet(conn))
            } else {
                outbound.connect_packet(metadata).await
            }
        })
    }
    fn attach_services(&self, services: &ours_api::Services) {
        let cache = ours_api::cache::of(services);
        let cache = cache.as_ref();
        if !self.inner.restored.swap(true, Ordering::AcqRel)
            && self.inner.test.is_none()
            && self.inner.persistent_tag.load(Ordering::Acquire)
            && let Some(tag) = cache.and_then(|c| c.load_selected(&self.inner.tag))
        {
            if self.inner.tags.contains(&tag) {
                self.inner.update(vec![tag.clone()], vec![tag]);
                self.inner.manual_choice.store(true, Ordering::Release);
            } else if !self.inner.manual_choice.load(Ordering::Acquire) {
                lock(&self.inner.lost).member.get_or_insert(tag);
            }
        }
        if self.inner.test.is_none()
            && self.inner.persistent_tag.load(Ordering::Acquire)
            && self.inner.manual_choice.load(Ordering::Acquire)
            && let Some(cache) = cache
        {
            cache.store_selected(&self.inner.tag, &self.selected_for(Network::Tcp));
        }
        *lock(&self.inner.cache) = cache.cloned();
    }
    fn start(&self) {
        if self.inner.started.swap(true, Ordering::AcqRel) {
            return;
        }
        self.inner.active.store(true, Ordering::Release);
        self.inner.stop.send_replace(false);
        self.inner.announce();
        self.inner.touch();
        *lock(&self.inner.next) = Instant::now();
        if let Some(prober) = &self.inner.prober {
            prober.register(Arc::downgrade(&self.inner));
        }
    }
    fn close(&self) {
        let _selection = write(&self.inner.selected);
        self.inner.active.store(false, Ordering::Release);
        self.inner.started.store(false, Ordering::Release);
        lock(&self.inner.cache).take();
        self.inner.stop.send_replace(true);
        if let Some(prober) = &self.inner.prober {
            prober.wake();
        }
    }
}

/// The exact member used by this connection, independent of later selection/table changes.
struct Pinned {
    tag: String,
    kind: &'static str,
    member: Arc<dyn Outbound>,
    epoch: Option<PinnedEpoch>,
}
struct Unavailable {
    tag: String,
    fallback: bool,
}
impl Unavailable {
    fn error(&self) -> io::Error {
        io::Error::new(
            if self.fallback {
                io::ErrorKind::NotConnected
            } else {
                io::ErrorKind::Unsupported
            },
            "no supported member in outbound group",
        )
    }
}
impl Outbound for Unavailable {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &'static str {
        "unavailable"
    }
    fn supports(&self, _: Network) -> bool {
        false
    }
    fn connect_stream<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async { Err(self.error()) })
    }
    fn connect_packet<'a>(
        &'a self,
        _: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(self.error()) })
    }
}
impl Pinned {
    fn signal(&self) -> Option<Signal> {
        self.epoch.clone().map(PinnedEpoch::subscribe)
    }
}
impl Outbound for Pinned {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &'static str {
        self.kind
    }
    fn connection_member(&self) -> Option<&Arc<dyn Outbound>> {
        Some(&self.member)
    }
    fn supports(&self, network: Network) -> bool {
        self.member.supports(network)
    }
    fn multiplex(&self) -> bool {
        self.member.multiplex()
    }
    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            if let Some(mut signal) = self.signal() {
                let stream = tokio::select! { biased; _ = std::future::poll_fn(|cx| signal.poll(cx)) => return Err(interrupt::interrupted()), result = self.member.connect_stream(metadata) => result? };
                Ok(signal.stream(stream))
            } else {
                self.member.connect_stream(metadata).await
            }
        })
    }
    fn connect_packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async move {
            if let Some(mut signal) = self.signal() {
                let packet = tokio::select! { biased; _ = std::future::poll_fn(|cx| signal.poll(cx)) => return Err(interrupt::interrupted()), result = self.member.connect_packet(metadata) => result? };
                Ok(signal.packet(packet))
            } else {
                self.member.connect_packet(metadata).await
            }
        })
    }
}
impl Drop for Group {
    fn drop(&mut self) {
        self.close();
    }
}

/// Decodes a group as its section writes it: `members` are the outbounds, already resolved to
/// names. `allow_empty` is the loader's, for a group whose members come from subscriptions.
pub fn decode(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let mut members = ours_config::members(node, "group")?;
    let open = ours_config::take(&mut members, "allow_empty").is_some();
    ours_config::flat(&members, &[("outbounds", "`members` here")])?;
    let decoded = ours_config::decode_members::<GroupOptions>(members, node.span)?;
    let Some(group) = decoded
        .value
        .downcast_ref::<GroupOptions>()
        .filter(|_| open)
    else {
        return Ok(decoded);
    };
    Ok(ours_api::config::Decoded::new(GroupOptions {
        allow_empty: true,
        ..group.clone()
    }))
}

/// A group in the schema: `members` names outbounds or matches them.
fn schema(_: &ours_api::config::Decoders) -> ours_json::Value {
    use ours_config::schema::{any, fields_of, list_of, map_of, object, one_of, string, with};
    let pattern = object(&[("match", string())]);
    let members = one_of(vec![
        list_of(one_of(vec![string(), pattern.clone()])),
        pattern,
    ]);
    let probe = with(fields_of::<options::Probe>(&[]), &[]);
    let spread = one_of(vec![
        string(),
        object(&[("sticky", object(&[("ttl", string())]))]),
    ]);
    let automatic = with(
        fields_of::<options::Automatic>(&[]),
        &[("spread", spread.clone()), ("probe", probe.clone())],
    );
    let stable = with(
        fields_of::<options::Stable>(&[]),
        &[("spread", spread), ("probe", probe)],
    );
    let rank = one_of(vec![
        string(),
        object(&[
            ("manual", with(fields_of::<options::Manual>(&[]), &[])),
            ("order", automatic.clone()),
            ("delay", automatic),
            ("stable", stable),
        ]),
    ]);
    map_of(with(
        fields_of::<GroupOptions>(&["members"]),
        &[("members", members), ("rank", rank), ("reload", any())],
    ))
}

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "group",
    requires: &["tls", "cache"],
    provides: &[
        ours_api::Provide::Outbound {
            key: "group",
            decode,
            build: |tag, blocks, cx| {
                let group = Group::new(tag, blocks.protocol()?, &Tls::of(cx.services)?)?;
                // Every group of a native configuration is named, so its choice can be kept by name.
                if let Some(table) = cx.services.get::<DialTable>() {
                    group.set_table(&table);
                }
                group.set_persistent_tag(true);
                Ok(group)
            },
        },
        ours_api::Provide::Schema {
            name: "groups",
            schema,
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::Destination;
    use ours_api::adapter::Group as _;
    use std::task::{Context, Waker};

    struct Member(&'static str);
    impl Outbound for Member {
        fn tag(&self) -> &str {
            self.0
        }
        fn kind(&self) -> &'static str {
            "test"
        }
        fn supports(&self, _: Network) -> bool {
            true
        }
        fn connect_stream<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
            Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
        }
        fn connect_packet<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
            Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
        }
    }

    #[test]
    fn a_choice_made_after_the_pick_interrupts_it() {
        let options = GroupOptions {
            outbounds: vec!["a".into(), "b".into()],
            interrupt_exist_connections: true,
            ..GroupOptions::default()
        };
        let certificates =
            ours_mod_tls::Certificates::new(Some(&ours_mod_tls::CertificateOptions {
                store: "none".into(),
                ..Default::default()
            }));
        let group = Group::new("g", &options, &Tls::new(certificates.unwrap())).unwrap();
        let metadata = Metadata::new(
            "in".into(),
            "test",
            Network::Tcp,
            "192.0.2.1:1".parse().unwrap(),
            Destination::Socket("192.0.2.2:443".parse().unwrap()),
        );
        let pick = || {
            let resolve = |tag: &str| -> Option<Arc<dyn Outbound>> {
                Some(Arc::new(Member(if tag == "a" { "a" } else { "b" })))
            };
            group.inner.pick(&metadata, resolve).unwrap()
        };
        let interrupted = |epoch: Option<PinnedEpoch>| {
            let mut cx = Context::from_waker(Waker::noop());
            epoch.unwrap().subscribe().poll(&mut cx).is_ready()
        };
        let (member, epoch) = pick();
        assert_eq!(member.tag(), "a");
        group.select("b").unwrap();
        assert!(interrupted(epoch));
        let (member, epoch) = pick();
        assert_eq!(member.tag(), "b");
        assert!(!interrupted(epoch));
    }
}
