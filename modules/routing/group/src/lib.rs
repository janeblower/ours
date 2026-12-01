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
use interrupt::{Epoch, Signal};
use options::{Automatic, GroupOptions, Rank};
use ours_api::{BoxFuture, DialTable, Metadata, Network, Outbound, PacketConn, Stream};
use ours_tls_options::Tls;
use spread::Spreader;
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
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
/// The members connections go to now, the best first.
#[derive(Clone)]
struct Selected {
    tcp: Vec<String>,
    udp: Vec<String>,
}
pub(crate) struct Inner {
    tag: String,
    rank: &'static str,
    initial: String,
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
        *self.inner.table.write().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(table);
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
                    selected,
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
        initial: &str,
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
                initial: initial.into(),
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
        let prober = self
            .inner
            .prober
            .as_ref()
            .ok_or("the group does not probe its members")?;
        prober.check(Arc::downgrade(&self.inner)).await
    }
    /// Marks whether the configuration supplied a tag, rather than an automatic numeric ID.
    pub fn set_persistent_tag(&self, configured: bool) {
        self.inner
            .persistent_tag
            .store(configured, Ordering::Release);
    }
    pub fn delays(&self) -> Delays {
        self.inner
            .delays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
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
        let selected = self
            .inner
            .selected
            .read()
            .unwrap_or_else(|e| e.into_inner());
        match network {
            Network::Tcp => selected.tcp.clone(),
            Network::Udp => selected.udp.clone(),
        }
    }
}
impl Inner {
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
        self.table
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade()?
            .get(tag)
    }
    fn touch(&self) {
        let mut active = self.last_active.lock().unwrap_or_else(|e| e.into_inner());
        let idle = self
            .test
            .as_ref()
            .is_some_and(|test| active.elapsed() > test.idle);
        *active = Instant::now();
        if idle {
            if let Some(test) = &self.test {
                for health in self
                    .health
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .values_mut()
                {
                    if health.failed && health.successes < test.recovery {
                        health.successes = 0;
                    }
                }
            }
            *self.next.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
            if let Some(p) = &self.prober {
                p.wake();
            }
        }
    }
    fn target(&self, metadata: &Metadata) -> io::Result<(Arc<dyn Outbound>, Option<Signal>)> {
        let network = metadata.network;
        self.touch();
        if !self.active.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "outbound group is closed",
            ));
        }
        let selected = self.selected.read().unwrap_or_else(|e| e.into_inner());
        let chosen = match network {
            Network::Tcp => &selected.tcp,
            Network::Udp => &selected.udp,
        };
        let outbound = self
            .spread
            .choose(chosen, Some(metadata))
            .and_then(|tag| self.member(tag))
            .filter(|o| o.supports(network))
            .or_else(|| {
                if !self.guesses() {
                    return None;
                }
                self.tags
                    .iter()
                    .find_map(|tag| self.member(tag).filter(|o| o.supports(network)))
            })
            .ok_or_else(|| {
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
        Ok((outbound, self.interrupt.then(|| self.epoch.subscribe())))
    }
    fn update(&self, tcp: Vec<String>, udp: Vec<String>) {
        let mut selected = self.selected.write().unwrap_or_else(|e| e.into_inner());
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
            .then_some(self.inner.initial.as_str())
    }
    fn selection_is_manual(&self) -> bool {
        self.inner.manual_choice.load(Ordering::Acquire)
    }
    fn inherit_selection(&self, previous: &dyn ours_api::adapter::Group) {
        if self.configured_selection().is_some()
            && self.configured_selection() == previous.configured_selection()
            && previous.selection_is_manual()
            && let Some(tag) = previous.selected()
            && self.inner.tags.contains(&tag)
        {
            self.inner.update(vec![tag.clone()], vec![tag]);
            self.inner.manual_choice.store(true, Ordering::Release);
        }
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
        let network = metadata.network;
        self.inner.touch();
        let selected = self
            .inner
            .selected
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let chosen = match network {
            Network::Tcp => &selected.tcp,
            Network::Udp => &selected.udp,
        };
        let resolve = |tag: &str| {
            let member = table.get(tag)?;
            let member = member.as_group().map_or_else(
                || Arc::clone(member),
                |group| group.resolve_group(table, metadata),
            );
            member.supports(network).then_some(member)
        };
        let member = self
            .inner
            .spread
            .choose(chosen, Some(metadata))
            .and_then(|tag| resolve(tag))
            .or_else(|| {
                self.inner
                    .guesses()
                    .then(|| self.inner.tags.iter().find_map(|tag| resolve(tag)))
                    .flatten()
            })
            .unwrap_or_else(|| {
                Arc::new(Unavailable {
                    tag: self.inner.tag.clone(),
                    fallback: self.inner.is_ordered(),
                })
            });
        Arc::new(Pinned {
            tag: self.inner.tag.clone(),
            kind: self.kind(),
            member,
            epoch: self
                .inner
                .interrupt
                .then(|| (Arc::clone(&self.inner.epoch), self.inner.epoch.version())),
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
        let mut selected = self
            .inner
            .selected
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if !self.inner.active.load(Ordering::Acquire) {
            return Err("outbound group is closed".into());
        }
        let chosen = vec![tag.to_string()];
        let changed = selected.tcp != chosen || selected.udp != chosen;
        selected.tcp = chosen.clone();
        selected.udp = chosen;
        if !changed {
            return Ok(());
        }
        self.inner.manual_choice.store(true, Ordering::Release);
        if self.inner.interrupt {
            self.inner.epoch.switch();
        }
        if self.inner.persistent_tag.load(Ordering::Acquire)
            && let Some(cache) = &*self.inner.cache.lock().unwrap_or_else(|e| e.into_inner())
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
            && let Some(tag) = cache
                .and_then(|c| c.load_selected(&self.inner.tag))
                .filter(|tag| self.inner.tags.contains(tag))
        {
            self.inner.update(vec![tag.clone()], vec![tag]);
            self.inner.manual_choice.store(true, Ordering::Release);
        }
        if self.inner.test.is_none()
            && self.inner.persistent_tag.load(Ordering::Acquire)
            && self.inner.manual_choice.load(Ordering::Acquire)
            && let Some(cache) = cache
        {
            cache.store_selected(&self.inner.tag, &self.selected_for(Network::Tcp));
        }
        *self.inner.cache.lock().unwrap_or_else(|e| e.into_inner()) = cache.cloned();
    }
    fn start(&self) {
        if self.inner.started.swap(true, Ordering::AcqRel) {
            return;
        }
        self.inner.active.store(true, Ordering::Release);
        self.inner.stop.send_replace(false);
        self.inner.touch();
        *self.inner.next.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        if let Some(prober) = &self.inner.prober {
            prober.register(Arc::downgrade(&self.inner));
        }
    }
    fn close(&self) {
        let _selection = self
            .inner
            .selected
            .write()
            .unwrap_or_else(|e| e.into_inner());
        self.inner.active.store(false, Ordering::Release);
        self.inner.started.store(false, Ordering::Release);
        self.inner
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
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
    epoch: Option<(Arc<Epoch>, u64)>,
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
        self.epoch
            .as_ref()
            .map(|(epoch, version)| epoch.subscribe_version(*version))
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
    ours_config::rename(&mut members, &[("members", "outbounds")])?;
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
        fields_of::<GroupOptions>(&["outbounds"]),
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
