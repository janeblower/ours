//! Subscriptions at run time: what each holds now, read from its file or from the cache file
//! without the network, and downloaded again while the configuration runs.
//!
//! The servers live in the store of the instance, which every load of its configuration reads
//! from. A change to them is said to whoever runs the instance, which loads its configuration
//! again, under its `reload.connections`.

use ours_api::lock;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use ours_api::{DialTable, DnsCell};
use ours_config::dial::Dialers;
use ours_config::options::CacheFileOptions;
use ours_json::{Member, Node, Value};
use ours_tls_options::{OutboundTLSOptions, Tls};
use tokio::sync::{Notify, mpsc};
use tracing::{info, warn};

use crate::config::{
    Hwid, Imported, Reads, Report, Servers, Source, Subscription, Subscriptions, printable,
};
use crate::saved::{SavedSubscription, load_subscription, save_subscription};
use crate::store::{Held, Store, find};

/// Reads into `store` what the subscriptions of `sections` hold before anything is downloaded:
/// a file, or what the cache file saved of a URL. Says whether anything was read, which a
/// configuration loaded before it does not have yet.
fn prime(store: &Store, sections: &ours_api::config::Blocks) -> bool {
    let Some(subscriptions) = sections.get::<Subscriptions>("subscriptions") else {
        return false;
    };
    let cache = ours_config::options::file_options(sections);
    let mut read = false;
    for subscription in &subscriptions.0 {
        if find(&mut store.lock(), subscription).is_none() {
            let held = initial(subscription, cache.as_ref());
            store
                .lock()
                .entry(subscription.name.clone())
                .or_default()
                .push(held);
            read = true;
        }
    }
    read
}

/// What the subscriptions say about the loaded configuration, for the log.
fn warnings(store: &Store, subscriptions: &[Subscription]) -> Vec<String> {
    let mut store = store.lock();
    let mut warnings = Vec::new();
    for subscription in subscriptions {
        let Some(held) = find(&mut store, subscription) else {
            continue;
        };
        if let Some(error) = &held.status.error {
            warnings.push(format!("subscription `{}`: {error}", subscription.name));
        }
        for (label, reason) in &held.status.skipped {
            warnings.push(format!(
                "subscription `{}`: skipped {label}: {reason}",
                subscription.name
            ));
        }
    }
    warnings
}

/// What a subscription may be at most, from a provider or a file.
const MAX_SUBSCRIPTION_BYTES: u64 = 4 << 20;

/// A subscription file, held to what a provider may send.
fn read_limited(path: &str) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut content = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_SUBSCRIPTION_BYTES + 1)
        .read_to_end(&mut content)?;
    match content.len() as u64 > MAX_SUBSCRIPTION_BYTES {
        true => Err(std::io::Error::other(format!(
            "larger than {MAX_SUBSCRIPTION_BYTES} bytes"
        ))),
        false => Ok(content),
    }
}

/// What a subscription holds before anything is downloaded: its file, or what the cache file
/// saved of its URL.
#[expect(
    clippy::disallowed_methods,
    reason = "read before the instance and its clock are built; the file is read again by it"
)]
fn initial(subscription: &Subscription, cache: Option<&CacheFileOptions>) -> Held {
    let mut held = Held {
        source: Some(subscription.source.clone()),
        ..Held::default()
    };
    let content = match &subscription.source {
        Source::File(path) => match read_limited(path) {
            Ok(content) => content,
            Err(error) => {
                held.status.error = Some(format!("read {path}: {error}"));
                return held;
            }
        },
        Source::Remote(url) => {
            let saved = cache
                .and_then(|cache| load_subscription(cache, &subscription.name))
                .filter(|saved| saved.url == *url);
            let Some(saved) = saved else {
                held.status.error = Some("not downloaded yet".to_string());
                return held;
            };
            held.status.updated = Some(saved.updated);
            held.status.etag = saved.etag;
            held.status.last_modified = saved.last_modified;
            held.status.userinfo = saved.userinfo;
            saved.content
        }
    };
    match parse(&content) {
        Ok((servers, groups, format, skipped)) => {
            held.status.updated.get_or_insert_with(SystemTime::now);
            held.servers = servers;
            held.groups = groups;
            held.status.format = format;
            held.status.skipped = skipped;
        }
        Err(error) => {
            held.status.updated = None;
            held.status.error = Some(error);
        }
    }
    held
}

/// The servers of some content, its format and what was left out.
pub type Parsed = (
    Vec<Imported>,
    Vec<crate::Group>,
    String,
    Vec<(String, String)>,
);

/// Reads what a subscription holds. A server of a protocol the binary lacks is read like any
/// other: the loader leaves it out, with the reason, when the configuration takes the servers.
pub fn parse(content: &[u8]) -> Result<Parsed, String> {
    read(content, &|_| true)
}

/// The same, leaving out the servers of protocols `supported` does not have.
pub fn read(content: &[u8], supported: &dyn Fn(&str) -> bool) -> Result<Parsed, String> {
    let parsed = crate::parse(content, supported).map_err(|error| printable(&error.to_string()))?;
    let servers = parsed
        .servers
        .into_iter()
        .map(|server| Imported {
            name: server.name,
            outbound: server.outbound,
            detour: server.detour,
        })
        .collect();
    let skipped = parsed
        .skipped
        .into_iter()
        .map(|skipped| (printable(&skipped.label), printable(&skipped.reason)))
        .collect();
    Ok((servers, parsed.groups, parsed.format.to_string(), skipped))
}

/// Servers taken in that no configuration has loaded with yet: those before them stay, in the
/// store and in the cache file, until a reload with these succeeds, so that a subscription which
/// would not load can neither stop the reloads that follow nor the next start.
#[derive(Clone, Debug)]
pub struct Pending {
    generation: u64,
    servers: Vec<Imported>,
    groups: Vec<crate::Group>,
    format: String,
    skipped: Vec<(String, String)>,
    updated: SystemTime,
    tags: Tags,
    saved: Option<(CacheFileOptions, SavedSubscription)>,
}

/// What a conditional request names the content by; empty for a file.
#[derive(Clone, Debug, Default)]
struct Tags {
    etag: String,
    last_modified: String,
}

fn save(name: &str, saved: Option<(CacheFileOptions, SavedSubscription)>) {
    if let Some((cache, saved)) = saved
        && let Err(error) = save_subscription(&cache, name, &saved)
    {
        warn!("subscription `{name}`: {error}");
    }
}

/// Takes in content read or downloaded now. Says whether the servers changed: then they wait,
/// with their date, `tags` and `saved`, for a reload to take them; content that fails to read
/// leaves the servers as they were.
fn take_in(
    store: &Store,
    subscription: &Subscription,
    content: &[u8],
    now: SystemTime,
    tags: Tags,
    saved: Option<(CacheFileOptions, SavedSubscription)>,
) -> Result<bool, String> {
    static GENERATION: ours_atomic64::AtomicU64 = ours_atomic64::AtomicU64::new(0);
    let parsed = parse(content);
    let mut store = store.lock();
    let Some(held) = find(&mut store, subscription) else {
        return Ok(false);
    };
    match parsed {
        Ok((servers, groups, format, skipped)) => {
            held.status.error = None;
            if held.servers == servers && held.groups == groups {
                held.pending = None;
                held.status.unchanged(now);
                held.status.etag = tags.etag;
                held.status.last_modified = tags.last_modified;
                held.status.format = format;
                held.status.skipped = skipped;
                drop(store);
                save(&subscription.name, saved);
                return Ok(false);
            }
            held.pending = Some(Pending {
                generation: GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                servers,
                groups,
                format,
                skipped,
                updated: now,
                tags,
                saved,
            });
            Ok(true)
        }
        Err(error) => {
            held.status.error = Some(error.clone());
            Err(error)
        }
    }
}

/// What a reload for the subscriptions loads: the servers pending when it began, and the ones
/// in use where none are.
pub struct Trial {
    store: Store,
    tried: Vec<u64>,
    reports: Mutex<Vec<(Subscription, Report)>>,
}

impl Trial {
    fn tried<'a>(&self, held: &'a Held) -> Option<&'a Pending> {
        held.pending
            .as_ref()
            .filter(|pending| self.tried.contains(&pending.generation))
    }

    /// What a load of the configuration reads the servers from, for `Decoders::with_held`.
    pub fn reads(self: &Arc<Self>) -> Reads {
        Reads(Arc::clone(self) as Arc<dyn Servers>)
    }

    /// Puts the tried servers in use, and in the cache file, if the configuration with them
    /// loaded and runs; otherwise leaves them out, with `result`'s error.
    pub fn settle(&self, result: Result<(), &str>) {
        let mut saves = Vec::new();
        {
            let mut store = self.store.lock();
            if result.is_ok() {
                let reports = std::mem::take(&mut *lock(&self.reports));
                for (subscription, report) in reports {
                    if let Some(held) = find(&mut store, &subscription) {
                        if self.tried(held).is_some() {
                            held.status.last = Some(changes(&held.status.servers, &report.servers));
                        }
                        held.status.servers = report.servers;
                        held.status.dropped = report.dropped;
                    }
                }
            }
            for (name, held) in store.iter_mut() {
                for held in held {
                    if self.tried(held).is_none() {
                        continue;
                    }
                    let Some(pending) = held.pending.take() else {
                        continue;
                    };
                    match result {
                        Ok(()) => {
                            held.servers = pending.servers;
                            held.groups = pending.groups;
                            held.status.format = pending.format;
                            held.status.skipped = pending.skipped;
                            held.status.updated = Some(pending.updated);
                            held.status.etag = pending.tags.etag;
                            held.status.last_modified = pending.tags.last_modified;
                            saves.push((name.clone(), pending.saved));
                        }
                        Err(error) => held.status.error = Some(error.to_string()),
                    }
                }
            }
        }
        for (name, saved) in saves {
            save(&name, saved);
        }
    }
}

impl Servers for Trial {
    fn servers(&self, subscription: &Subscription) -> Option<Vec<Imported>> {
        find(&mut self.store.lock(), subscription).map(|held| match self.tried(held) {
            Some(pending) => pending.servers.clone(),
            None => held.servers.clone(),
        })
    }

    fn groups(&self, subscription: &Subscription) -> Vec<crate::Group> {
        find(&mut self.store.lock(), subscription)
            .map(|held| match self.tried(held) {
                Some(pending) => pending.groups.clone(),
                None => held.groups.clone(),
            })
            .unwrap_or_default()
    }

    fn report(&self, subscription: &Subscription, report: Report) {
        // A load has several passes, and only the last says what the configuration has.
        let mut reports = lock(&self.reports);
        reports.retain(|(reported, _)| reported != subscription);
        reports.push((subscription.clone(), report));
    }
}

/// How many of `after` are not in `before`, and the other way round.
fn changes(before: &[String], after: &[String]) -> (usize, usize) {
    let missing = |from: &[String], names: &[String]| {
        let from: std::collections::HashSet<&String> = from.iter().collect();
        names.iter().filter(|name| !from.contains(name)).count()
    };
    (missing(before, after), missing(after, before))
}

/// Marks an update of `subscription` as running, or as over with how it failed.
fn updating(store: &Store, subscription: &Subscription, over: Option<Result<(), &str>>) {
    if let Some(held) = find(&mut store.lock(), subscription) {
        held.status.updating = over.is_none();
        if let Some(Err(error)) = over {
            held.status.error = Some(error.to_string());
        }
    }
}

/// The subscriptions as the Admin API lists them.
fn status(store: &Store) -> Value {
    let store = store.lock();
    let mut held: Vec<(&String, &Held)> = store
        .iter()
        .flat_map(|(name, held)| {
            held.iter()
                .filter(|held| held.active)
                .map(move |held| (name, held))
        })
        .collect();
    held.sort_by_key(|(name, _)| *name);
    let text = |value: &str| Node::new(Value::String(value.to_string()));
    let pairs = |items: &[(String, String)]| {
        Node::new(Value::Array(
            items
                .iter()
                .map(|(label, reason)| {
                    Node::new(Value::Object(vec![
                        Member::new("name", text(label)),
                        Member::new("reason", text(reason)),
                    ]))
                })
                .collect(),
        ))
    };
    let items = held
        .into_iter()
        .map(|(name, held)| {
            let status = &held.status;
            let (kind, location) = match &held.source {
                Some(Source::Remote(url)) => ("remote", ours_http::redact(url)),
                Some(Source::File(path)) => ("file", path.clone()),
                None => ("", String::new()),
            };
            let last = match status.last {
                Some((added, removed)) => Value::Object(vec![
                    Member::new("added", Value::Number((added as u64).into())),
                    Member::new("removed", Value::Number((removed as u64).into())),
                ]),
                None => Value::Null,
            };
            let mut members = vec![
                Member::new("name", text(name)),
                Member::new("source", text(kind)),
                Member::new("location", text(&location)),
                Member::new("format", text(&status.format)),
                Member::new(
                    "servers",
                    Node::new(Value::Array(
                        status.servers.iter().map(|server| text(server)).collect(),
                    )),
                ),
                Member::new("skipped", pairs(&status.skipped)),
                Member::new("dropped", pairs(&status.dropped)),
                // Until the configuration has the servers, what is listed is the ones before.
                Member::new(
                    "updating",
                    Value::Bool(status.updating || held.pending.is_some()),
                ),
                Member::new("last", last),
            ];
            if let Some(updated) = status
                .updated
                .and_then(|updated| updated.duration_since(SystemTime::UNIX_EPOCH).ok())
            {
                members.push(Member::new(
                    "updated",
                    Value::Number(updated.as_secs().into()),
                ));
            }
            if let Some(error) = &status.error {
                members.push(Member::new("error", text(error)));
            }
            if !status.userinfo.is_empty() {
                members.push(Member::new("userinfo", userinfo(&status.userinfo)));
            }
            Node::new(Value::Object(members))
        })
        .collect();
    Value::Array(items)
}

/// `upload=1; download=2; total=3; expire=4` as numbers by name.
fn userinfo(header: &str) -> Value {
    let members = header
        .split(';')
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            let value: u64 = value.trim().parse().ok()?;
            Some(Member::new(key.trim(), Value::Number(value.into())))
        })
        .collect();
    Value::Object(members)
}

/// What tells this machine from another: its id, or the address of its first network card.
fn machine() -> Option<String> {
    let read = |path: &std::path::Path| {
        std::fs::read_to_string(path)
            .ok()
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty())
    };
    if let Some(id) = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|path| read(path.as_ref()))
    {
        return Some(id);
    }
    // A card of the machine has a device behind it; a bridge or a tunnel has none.
    let mut cards: Vec<std::path::PathBuf> = std::fs::read_dir("/sys/class/net")
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.join("device").exists())
        .collect();
    cards.sort();
    cards
        .iter()
        .filter_map(|card| read(&card.join("address")))
        .find(|address| address != "00:00:00:00:00:00")
}

/// The `X-HWID` of `machine` for the subscription at `url`: one subscription cannot tell it is
/// the device another one sees.
fn device(machine: &str, url: &str) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::new()
        .chain_update(machine)
        .chain_update("\n")
        .chain_update(url)
        .finalize();
    digest[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn hwid(subscription: &Subscription, url: &str) -> Option<String> {
    static MACHINE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    match &subscription.hwid {
        Hwid::Auto => MACHINE
            .get_or_init(machine)
            .as_deref()
            .map(|machine| device(machine, url)),
        Hwid::Random => {
            use rand_core::Rng;
            let mut bytes = [0u8; 16];
            rand_core::UnwrapErr(getrandom::SysRng).fill_bytes(&mut bytes);
            Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
        }
        Hwid::None => None,
        Hwid::Fixed(value) => Some(value.clone()),
    }
}

/// How soon a download that failed is tried again, unless `update` is sooner.
const RETRY: Duration = Duration::from_secs(5 * 60);

/// What a download goes through: the outbounds, dialers, DNS and TLS of the configuration
/// that runs, which move with each reload.
#[derive(Clone)]
pub struct Reach {
    pub table: Arc<DialTable>,
    pub dialers: Arc<dyn Dialers>,
    pub dns: Option<Arc<DnsCell>>,
    pub tls: Tls,
    pub cache: Option<CacheFileOptions>,
    /// What dates the updates.
    pub clock: ours_clock::Clock,
}

/// The subscriptions of one instance: what each holds, the downloads that keep them up to date,
/// and where a change of their servers is said. The unit publishes it in the services of the
/// instance; another instance in the process has its own.
pub struct Manager {
    store: Store,
    tasks: Mutex<Tasks>,
    said: mpsc::Sender<()>,
    heard: Mutex<Option<mpsc::Receiver<()>>>,
}

type Tasks = HashMap<String, (Subscription, Arc<Notify>, tokio::task::JoinHandle<()>)>;

impl Default for Manager {
    fn default() -> Manager {
        let (said, heard) = mpsc::channel(1);
        Manager {
            store: Store::default(),
            tasks: Mutex::default(),
            said,
            heard: Mutex::new(Some(heard)),
        }
    }
}

impl Manager {
    /// Reads into the store what the subscriptions of `sections` hold before anything is
    /// downloaded: a file, or what the cache file saved of a URL. Says whether anything was
    /// read, which a configuration loaded before it does not have yet.
    pub fn prime(&self, sections: &ours_api::config::Blocks) -> bool {
        prime(&self.store, sections)
    }

    /// What a load of the configuration reads the servers from, for `Decoders::with_held`.
    pub fn reads(&self) -> Reads {
        Reads(Arc::new(self.store.clone()))
    }

    /// What a reload for the subscriptions tries: the servers pending now.
    pub fn trial(&self) -> Arc<Trial> {
        let tried = self
            .store
            .lock()
            .values()
            .flatten()
            .filter_map(|held| held.pending.as_ref())
            .map(|pending| pending.generation)
            .collect();
        Arc::new(Trial {
            store: self.store.clone(),
            tried,
            reports: Mutex::default(),
        })
    }

    /// What the subscriptions say about the loaded configuration, for the log.
    pub fn warnings(&self, subscriptions: &[Subscription]) -> Vec<String> {
        warnings(&self.store, subscriptions)
    }

    /// The subscriptions as the Admin API lists them.
    pub fn status(&self) -> Value {
        status(&self.store)
    }

    /// Takes over what `other` holds: what was read before this instance was built.
    pub fn adopt(&self, other: &Manager) {
        let held = std::mem::take(&mut *other.store.lock());
        *self.store.lock() = held;
    }

    /// What receives a message when the servers of a subscription change; given out once.
    pub fn changes(&self) -> Option<mpsc::Receiver<()>> {
        lock(&self.heard).take()
    }

    fn tasks(&self) -> MutexGuard<'_, Tasks> {
        lock(&self.tasks)
    }

    /// Follows `subscriptions`, those of the configuration that runs now: new ones start,
    /// changed ones start over, gone ones stop.
    fn configure(&self, subscriptions: &[Subscription], reach: Reach) {
        {
            let mut store = self.store.lock();
            store.retain(|name, _| {
                subscriptions
                    .iter()
                    .any(|subscription| subscription.name == *name)
            });
            for subscription in subscriptions {
                if let Some(held) = store.get_mut(&subscription.name) {
                    held.retain(|held| held.source.as_ref() == Some(&subscription.source));
                    for held in held.iter_mut() {
                        held.active = true;
                    }
                }
            }
        }
        let mut tasks = self.tasks();
        tasks.retain(|name, (subscription, _, task)| {
            let kept = subscriptions.iter().any(|next| next == subscription) && !task.is_finished();
            if !kept {
                task.abort();
            }
            kept && name == &subscription.name
        });
        for subscription in subscriptions {
            if tasks.contains_key(&subscription.name) {
                continue;
            }
            let wake = Arc::new(Notify::new());
            let task = ours_api::task::spawn(follow(
                self.store.clone(),
                subscription.clone(),
                reach.clone(),
                Arc::clone(&wake),
                self.said.clone(),
            ));
            tasks.insert(
                subscription.name.clone(),
                (subscription.clone(), wake, task),
            );
        }
    }

    fn stop(&self) {
        for (_, (_, _, task)) in self.tasks().drain() {
            task.abort();
        }
    }

    /// Downloads one subscription, or all of them, now; files are read again.
    pub fn update(&self, name: Option<&str>) -> Result<Vec<String>, String> {
        let mut started = Vec::new();
        for (subscription, wake, task) in self.tasks().values() {
            if name.is_none_or(|name| name == subscription.name) {
                let mut store = self.store.lock();
                if !task.is_finished()
                    && let Some(held) = find(&mut store, subscription)
                    && !std::mem::replace(&mut held.status.updating, true)
                {
                    wake.notify_one();
                }
                started.push(subscription.name.clone());
            }
        }
        match name {
            Some(name) if started.is_empty() => Err(format!("no subscription `{name}`")),
            _ => Ok(started),
        }
    }
}

/// Follows the subscriptions of each configuration the instance runs.
#[derive(Default)]
pub struct Follow {
    manager: Arc<Manager>,
}

/// The subscriptions of a configuration that is built and not yet running.
struct Next {
    manager: Arc<Manager>,
    subscriptions: Vec<Subscription>,
    reach: Reach,
}

impl ours_api::Unit for Follow {
    fn build(&self, build: &mut ours_api::Build<'_>) -> Result<Box<dyn ours_api::Stage>, String> {
        let subscriptions = build
            .section::<Subscriptions>("subscriptions")
            .map(|subscriptions| subscriptions.0.clone())
            .unwrap_or_default();
        let reach = Reach {
            table: build.services.require::<DialTable>()?,
            dialers: ours_config::dial::dialers(build.services)?,
            dns: Some(Arc::clone(build.dns)),
            tls: Tls::of(build.services)?,
            cache: ours_config::options::file_options(build.sections),
            clock: ours_config::options::clock(build.services),
        };
        build.services.insert(Arc::clone(&self.manager));
        Ok(Box::new(Next {
            manager: Arc::clone(&self.manager),
            subscriptions,
            reach,
        }))
    }

    fn close(&self) {
        self.manager.stop();
    }
}

impl ours_api::Stage for Next {
    fn commit(self: Box<Self>) {
        self.manager.configure(&self.subscriptions, self.reach);
    }
}

/// Keeps one subscription up to date: a file when it changes, a URL every `update`.
async fn follow(
    store: Store,
    subscription: Subscription,
    reach: Reach,
    wake: Arc<Notify>,
    changed: mpsc::Sender<()>,
) {
    let name = subscription.name.clone();
    match &subscription.source {
        Source::File(path) => {
            let mut watcher = match ours_net_sys::watch::Watcher::new(std::path::Path::new(path)) {
                Ok(watcher) => Some(watcher),
                Err(error) => {
                    warn!("subscription `{name}`: watch {path}: {error}");
                    None
                }
            };
            // The file was read when the configuration loaded, before anything watched it: what
            // changed since then is read now, the rest as the watcher says.
            let mut first = true;
            loop {
                if !std::mem::take(&mut first) {
                    match &mut watcher {
                        Some(watcher) => tokio::select! {
                            result = watcher.changed() => if result.is_err() { return },
                            () = wake.notified() => {}
                        },
                        None => wake.notified().await,
                    }
                }
                updating(&store, &subscription, None);
                let taken = tokio::task::spawn_blocking({
                    let path = path.clone();
                    move || read_limited(&path)
                })
                .await
                .unwrap_or_else(|error| Err(std::io::Error::other(error)))
                .map_err(|error| format!("read {path}: {error}"))
                .and_then(|content| {
                    take_in(
                        &store,
                        &subscription,
                        &content,
                        reach.clock.now(),
                        Tags::default(),
                        None,
                    )
                });
                let over = taken.as_ref().map(drop).map_err(String::as_str);
                updating(&store, &subscription, Some(over));
                match taken {
                    Ok(true) => {
                        info!("subscription `{name}`: servers changed");
                        let _ = changed.try_send(());
                    }
                    Ok(false) => {}
                    Err(error) => warn!("subscription `{name}`: {error}"),
                }
            }
        }
        Source::Remote(_) => loop {
            updating(&store, &subscription, None);
            let taken = download(&store, &subscription, &reach).await;
            let over = taken.as_ref().map(drop).map_err(String::as_str);
            updating(&store, &subscription, Some(over));
            let next = match taken {
                Ok(true) => {
                    info!("subscription `{name}`: servers changed");
                    let _ = changed.try_send(());
                    subscription.update
                }
                Ok(false) => subscription.update,
                Err(error) => {
                    warn!("subscription `{name}`: {error}; the servers stay as they were");
                    subscription.update.min(RETRY)
                }
            };
            tokio::select! {
                () = tokio::time::sleep(next) => {}
                () = wake.notified() => {}
            }
        },
    }
}

/// The response to a download, before it is taken in.
pub struct Downloaded {
    /// `None` when the server says nothing changed.
    pub content: Option<Vec<u8>>,
    pub etag: String,
    pub last_modified: String,
    pub userinfo: String,
}

/// Downloads `subscription` once; `etag` and `last_modified` make the request conditional.
pub async fn get(
    subscription: &Subscription,
    reach: &Reach,
    etag: &str,
    last_modified: &str,
) -> Result<Downloaded, String> {
    let Source::Remote(url) = &subscription.source else {
        return Err("not a remote subscription".to_string());
    };
    if ours_http::Url::parse(url)?.https {
        reach.tls.require_available()?;
    }
    let outbound = ours_config::dial::download_through(
        "subscription",
        subscription.via.as_deref(),
        &reach.table,
        reach.dialers.as_ref(),
        reach.dns.clone(),
    )?;
    let tls = reach.tls.http(&OutboundTLSOptions::default())?;
    let client = ours_http::Client::new(tls, Vec::new());
    let mut headers: Vec<(&str, &str)> = subscription
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    if !subscription
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
    {
        // Panels can use this header to select the subscription format.
        headers.push(("User-Agent", ours_http::USER_AGENT));
    }
    let hwid = hwid(subscription, url);
    if let Some(hwid) = &hwid {
        headers.push(("X-HWID", hwid));
    }
    if !etag.is_empty() {
        headers.push(("If-None-Match", etag));
    }
    if !last_modified.is_empty() {
        headers.push(("If-Modified-Since", last_modified));
    }
    let response = client
        .get_limited(outbound.as_ref(), url, &headers, MAX_SUBSCRIPTION_BYTES)
        .await?;
    let header = |name: &str| response.header(name).unwrap_or("").to_string();
    let etag = header("ETag");
    let last_modified = header("Last-Modified");
    let userinfo = header("subscription-userinfo");
    let content = match response.status {
        200 => Some(response.body),
        304 => None,
        _ => return Err(format!("unexpected status: {}", response.status_text)),
    };
    Ok(Downloaded {
        content,
        etag,
        last_modified,
        userinfo,
    })
}

/// Downloads a subscription and takes it in, to be saved in the cache file once a configuration
/// loads with it. Says whether the servers changed.
async fn download(
    store: &Store,
    subscription: &Subscription,
    reach: &Reach,
) -> Result<bool, String> {
    let name = &subscription.name;
    let (etag, last_modified) = {
        let mut store = store.lock();
        let status = find(&mut store, subscription).map(|held| {
            (
                held.status.etag.clone(),
                held.status.last_modified.clone(),
                !held.servers.is_empty() || held.status.error.is_none(),
            )
        });
        match status {
            // Without servers to keep, a conditional request could only say to keep nothing.
            Some((etag, last_modified, true)) => (etag, last_modified),
            _ => (String::new(), String::new()),
        }
    };
    let downloaded = get(subscription, reach, &etag, &last_modified).await?;
    let now = reach.clock.now();
    let Source::Remote(url) = &subscription.source else {
        return Ok(false);
    };
    let Some(content) = downloaded.content else {
        if let Some(held) = find(&mut store.lock(), subscription) {
            held.pending = None;
            held.status.unchanged(now);
            held.status.error = None;
        }
        if let Some(cache) = &reach.cache
            && let Some(mut saved) = load_subscription(cache, name)
        {
            saved.updated = now;
            if let Err(error) = save_subscription(cache, name, &saved) {
                warn!("subscription `{name}`: {error}");
            }
        }
        return Ok(false);
    };
    let saved = reach.cache.clone().map(|cache| {
        let saved = SavedSubscription {
            content: content.clone(),
            updated: now,
            etag: downloaded.etag.clone(),
            last_modified: downloaded.last_modified.clone(),
            userinfo: downloaded.userinfo.clone(),
            url: url.clone(),
        };
        (cache, saved)
    });
    let tags = Tags {
        etag: downloaded.etag,
        last_modified: downloaded.last_modified,
    };
    let changed = take_in(store, subscription, &content, now, tags, saved)?;
    if let Some(held) = find(&mut store.lock(), subscription) {
        held.status.userinfo = downloaded.userinfo;
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_past_the_limit_is_not_read() {
        let path = std::env::temp_dir().join(format!("ours-sub-limit-{}", std::process::id()));
        std::fs::write(&path, vec![b'a'; MAX_SUBSCRIPTION_BYTES as usize + 1]).unwrap();
        let read = read_limited(path.to_str().unwrap());
        let _ = std::fs::remove_file(&path);
        assert!(
            read.is_err(),
            "{} bytes were read",
            read.map_or(0, |read| read.len())
        );
        assert_eq!(read_limited("/dev/null").unwrap(), b"");
    }

    #[test]
    fn a_device_is_the_same_to_one_subscription_and_another_to_the_next() {
        let one = device("4c4c4544-0042", "https://a.example/sub");
        assert_eq!(one, device("4c4c4544-0042", "https://a.example/sub"));
        assert_eq!(one.len(), 32);
        assert_ne!(one, device("4c4c4544-0042", "https://b.example/sub"));
        assert_ne!(one, device("4c4c4544-0043", "https://a.example/sub"));
    }

    fn sections(subscription: &Subscription) -> ours_api::config::Blocks {
        let mut sections = ours_api::config::Blocks::new();
        sections.insert(
            "subscriptions",
            ours_api::config::Decoded {
                value: Arc::new(Subscriptions(vec![subscription.clone()])),
                canonical: Value::Null,
                references: Vec::new(),
                cold: None,
                written: Vec::new(),
                gives: Vec::new(),
                parts: Vec::new(),
                defaults: Vec::new(),
            },
        );
        sections
    }

    #[test]
    fn two_managers_do_not_see_each_others_subscriptions() {
        let path = std::env::temp_dir().join(format!("ours-two-managers-{}", std::process::id()));
        std::fs::write(&path, "trojan://secret@one.example:443#one\n").unwrap();
        let subscription = Subscription {
            name: "sub".to_string(),
            source: Source::File(path.to_string_lossy().into_owned()),
            update: Duration::from_secs(3600),
            via: None,
            headers: Vec::new(),
            hwid: Hwid::None,
        };
        let servers = |manager: &Manager| {
            manager
                .reads()
                .0
                .servers(&subscription)
                .map(|servers| servers.len())
        };
        let (one, other) = (Manager::default(), Manager::default());
        assert!(one.prime(&sections(&subscription)));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(servers(&one), Some(1));
        assert_eq!(
            servers(&other),
            None,
            "the other manager sees the first one's servers"
        );
        assert!(one.changes().is_some() && other.changes().is_some());
        assert!(one.changes().is_none(), "the receiver is given out twice");

        other.adopt(&one);
        assert_eq!(servers(&other), Some(1));
        assert_eq!(
            servers(&one),
            None,
            "adopted servers stay with the first manager"
        );
    }

    /// A panel that answers 200 with a login page or with nothing must not take the servers away.
    #[cfg(feature = "links")]
    #[test]
    fn content_that_is_no_subscription_keeps_the_servers() {
        let path = std::env::temp_dir().join(format!("ours-kept-servers-{}", std::process::id()));
        std::fs::write(&path, "trojan://a@one.example:443#one\n").unwrap();
        let subscription = Subscription {
            name: "sub".to_string(),
            source: Source::File(path.to_string_lossy().into_owned()),
            update: Duration::from_secs(3600),
            via: None,
            headers: Vec::new(),
            hwid: Hwid::None,
        };
        let manager = Manager::default();
        assert!(manager.prime(&sections(&subscription)));
        std::fs::remove_file(&path).unwrap();
        for content in [
            &b"<!DOCTYPE html><title>Sign in</title>"[..],
            b"",
            b"[]",
            b"vmess://e30=\n",
            b"\xff\xfe\x00",
        ] {
            let taken = take_in(
                &manager.store,
                &subscription,
                content,
                SystemTime::UNIX_EPOCH,
                Tags::default(),
                None,
            );
            let case = String::from_utf8_lossy(content);
            let error = taken.expect_err(&case);
            // The next reload, whatever starts it, loads with the servers there were.
            let trial = manager.trial();
            let servers = trial.reads().0.servers(&subscription).unwrap();
            trial.settle(Ok(()));
            assert_eq!(servers.len(), 1, "{case}");
            let mut store = manager.store.lock();
            let status = &find(&mut store, &subscription).unwrap().status;
            assert_eq!(status.error, Some(error), "{case}");
        }
    }

    #[cfg(all(feature = "cache", feature = "links"))]
    #[test]
    fn servers_wait_for_a_configuration_that_loads_with_them() {
        let directory =
            std::env::temp_dir().join(format!("ours-pending-servers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("servers.txt");
        std::fs::write(&path, "trojan://a@one.example:443#one\n").unwrap();
        let subscription = Subscription {
            name: "sub".to_string(),
            source: Source::File(path.to_string_lossy().into_owned()),
            update: Duration::from_secs(3600),
            via: None,
            headers: Vec::new(),
            hwid: Hwid::None,
        };
        let cache = CacheFileOptions {
            enabled: true,
            path: directory.display().to_string(),
            ..Default::default()
        };
        let manager = Manager::default();
        assert!(manager.prime(&sections(&subscription)));
        let names = |reads: Reads| -> Vec<String> {
            let servers = reads.0.servers(&subscription).unwrap_or_default();
            servers.into_iter().map(|server| server.name).collect()
        };
        let next = b"trojan://a@one.example:443#one\ntrojan://b@two.example:443#two\n";
        let take = || {
            let saved = SavedSubscription {
                content: next.to_vec(),
                updated: SystemTime::UNIX_EPOCH,
                etag: String::new(),
                last_modified: String::new(),
                userinfo: String::new(),
                url: "https://panel.example/sub".to_string(),
            };
            let now = SystemTime::UNIX_EPOCH;
            let tags = Tags {
                etag: "next".to_string(),
                ..Tags::default()
            };
            take_in(
                &manager.store,
                &subscription,
                next,
                now,
                tags,
                Some((cache.clone(), saved)),
            )
        };

        let status = || {
            let mut store = manager.store.lock();
            find(&mut store, &subscription).unwrap().status.clone()
        };
        find(&mut manager.store.lock(), &subscription)
            .unwrap()
            .active = true;
        let listed = || ours_json::to_string_pretty(&manager.status());
        let read = status().updated;
        assert!(read.is_some_and(|read| read > SystemTime::UNIX_EPOCH));

        assert_eq!(take(), Ok(true));
        assert!(listed().contains("\"updating\": true"), "{}", listed());
        assert_eq!(names(manager.reads()), ["one"], "taken in before a reload");
        let trial = manager.trial();
        assert_eq!(names(trial.reads()), ["one", "two"]);
        trial.settle(Err("outbound `sub/two`: invalid"));
        assert_eq!(
            names(manager.reads()),
            ["one"],
            "kept after a failed reload"
        );
        assert_eq!(names(manager.trial().reads()), ["one"], "tried again");
        assert!(
            load_subscription(&cache, "sub").is_none(),
            "saved before a reload succeeded"
        );
        let refused = status();
        assert_eq!(
            refused.error.as_deref(),
            Some("outbound `sub/two`: invalid")
        );
        assert_eq!(
            (refused.updated, refused.etag.as_str(), refused.last),
            (read, "", None),
            "of the servers in use"
        );
        assert!(listed().contains("\"updating\": false"), "{}", listed());

        assert_eq!(take(), Ok(true));
        let trial = manager.trial();
        for servers in [vec!["sub/one", "sub/bad"], vec!["sub/one", "sub/two"]] {
            let report = Report {
                servers: servers.into_iter().map(str::to_string).collect(),
                ..Report::default()
            };
            trial.reads().0.report(&subscription, report);
        }
        trial.settle(Ok(()));
        assert_eq!(names(manager.reads()), ["one", "two"]);
        let taken = status();
        assert_eq!(
            (taken.updated, taken.etag.as_str(), taken.last),
            (Some(SystemTime::UNIX_EPOCH), "next", Some((2, 0)))
        );
        assert_eq!(load_subscription(&cache, "sub").unwrap().content, next);
        assert_eq!(take(), Ok(false), "the same servers again");
        assert_eq!(status().last, Some((0, 0)));
        let _ = std::fs::remove_dir_all(&directory);
    }
}
