//! The module as the process runs it: a unit that lives through reloads and holds the lists
//! compiled so far, the statistics and the query log. A reload swaps the filter in place; lists
//! compile once per content and stay compiled while the filter is off or another list names
//! them.

use ours_api::lock;
use ours_atomic64::AtomicU64;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use ours_api::{DialTable, DnsCell, Metadata};
use ours_config::dial::Dialers;
use ours_dns_types::filter::{Answered, Asked, Checked, Filter};
use ours_dns_types::message::Message;
use ours_tls_options::{OutboundTLSOptions, Tls};
use tokio::sync::Notify;
use tracing::{info, warn};

use crate::engine::{self, Active, Engine, Profile, Verdict};
use crate::list::{Compiled, Hit};
use crate::querylog::{self, Entry, QueryLog, Reason};
use crate::stats::{Event, Outcome, Stats};
use crate::syntax::{List, Options, Source};

/// Statistics and the file of the query log are written this often at most.
const FLUSH: Duration = Duration::from_secs(10 * 60);
/// A list that failed to download is tried again this soon, unless its update is sooner.
const RETRY: Duration = Duration::from_secs(5 * 60);
/// While a list has no version to filter with, it is tried again sooner: the network of a router
/// may come up after the process. The last one repeats.
const FIRST_RETRIES: [Duration; 3] = [
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(60),
];

/// Lists compile one at a time, so their peaks of scratch memory never add up.
static COMPILING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

#[expect(
    clippy::disallowed_methods,
    reason = "stats and pauses are read back at start, before ntp measures; the host's time keeps one frame"
)]
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// What a download goes through: the running configuration's outbounds, dialers, DNS and TLS.
#[derive(Clone)]
pub struct Reach {
    pub table: Arc<DialTable>,
    pub dialers: Arc<dyn Dialers>,
    pub dns: Option<Arc<DnsCell>>,
    pub tls: Tls,
}

/// One source of rules, compiled once whichever lists name it.
pub struct Loaded {
    pub source: Source,
    pub allow: bool,
    pub compiled: ArcSwapOption<Compiled>,
    pub status: Mutex<Status>,
    wake: Notify,
    task: Mutex<Option<tokio::task::AbortHandle>>,
}

#[derive(Default, Clone)]
pub struct Status {
    pub updated: Option<SystemTime>,
    pub error: Option<String>,
    /// It is being downloaded, read or compiled, or is about to be.
    pub updating: bool,
    /// After an error: when it is tried again, in seconds since the epoch.
    pub next_try: Option<u64>,
}

impl Loaded {
    fn new(source: Source, allow: bool) -> Arc<Loaded> {
        Arc::new(Loaded {
            source,
            allow,
            compiled: ArcSwapOption::empty(),
            status: Mutex::default(),
            wake: Notify::new(),
            task: Mutex::new(None),
        })
    }

    fn stop(&self) {
        let task = lock(&self.task).take();
        if let Some(task) = task {
            task.abort();
        }
    }

    pub fn status(&self) -> Status {
        lock(&self.status).clone()
    }

    /// Has the list updated now, unless it already is.
    fn wake(&self) -> bool {
        let mut status = lock(&self.status);
        let idle = !status.updating;
        if idle {
            status.updating = true;
            self.wake.notify_one();
        }
        idle
    }

    async fn begin(&self) {
        {
            let mut status = lock(&self.status);
            status.updating = true;
            status.next_try = None;
        }
        // What woke it while it was about to start is served by this start.
        tokio::select! {
            biased;
            () = self.wake.notified() => {}
            () = std::future::ready(()) => {}
        }
    }
}

#[derive(Default)]
struct State {
    options: Option<Arc<Options>>,
    reach: Option<Reach>,
    /// By the source's key and kind.
    loaded: HashMap<String, Arc<Loaded>>,
    rules: Option<(Vec<String>, Arc<Compiled>)>,
    flusher: Option<tokio::task::AbortHandle>,
    stats_path: Option<PathBuf>,
}

/// What the unit, the DNS filter, the route check and the Admin API share.
pub struct Shared {
    me: Weak<Shared>,
    engine: ArcSwapOption<Engine>,
    state: Mutex<State>,
    pub stats: Mutex<Stats>,
    /// Held from reading the statistics to having them on disk: a write under way must not bring
    /// back what was cleared.
    saving: Mutex<()>,
    pub log: Mutex<QueryLog>,
    /// Seconds since the epoch until which filtering is paused.
    pub paused_until: AtomicU64,
    /// Turned off at run time, whatever the configuration says.
    pub stopped: AtomicBool,
    /// The configuration has no `dns`, so there are no queries to filter.
    pub no_dns: AtomicBool,
}

fn loaded_key(source: &Source, allow: bool) -> String {
    format!("{} {}", if allow { "allow" } else { "block" }, source.key())
}

/// Where a source's compiled rules are kept.
fn cache_file(path: &Path, key: &str) -> PathBuf {
    path.join("lists")
        .join(format!("{:016x}.bin", crate::list::hash(key.as_bytes())))
}

impl Shared {
    pub fn new() -> Arc<Shared> {
        Arc::new_cyclic(|me| Shared {
            me: Weak::clone(me),
            engine: ArcSwapOption::empty(),
            state: Mutex::default(),
            stats: Mutex::new(Stats::new(24 * 3600)),
            saving: Mutex::default(),
            // Numbers keep growing over a restart: a page left open tells entries by them.
            log: Mutex::new(QueryLog::new(now() * 1000, 0, None)),
            paused_until: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            no_dns: AtomicBool::new(false),
        })
    }

    pub fn engine(&self) -> Option<Arc<Engine>> {
        self.engine.load_full()
    }

    /// Whether queries are checked now.
    pub fn active(&self, engine: &Engine) -> bool {
        self.idle(engine, None).is_none()
    }

    /// Why the queries of a client are not checked now.
    fn idle(&self, engine: &Engine, profile: Option<&Profile>) -> Option<Reason> {
        if !engine.options.enabled {
            Some(Reason::Off)
        } else if self.stopped.load(Ordering::Relaxed) {
            Some(Reason::Stopped)
        } else if self.paused_until.load(Ordering::Relaxed) > now() {
            Some(Reason::Paused)
        } else if profile.is_some_and(|profile| !profile.enabled) {
            Some(Reason::Client)
        } else {
            None
        }
    }

    /// The lists by source, for the API.
    pub fn loaded(&self) -> HashMap<String, Arc<Loaded>> {
        lock(&self.state).loaded.clone()
    }

    pub fn loaded_for(&self, source: &Source, allow: bool) -> Option<Arc<Loaded>> {
        lock(&self.state)
            .loaded
            .get(&loaded_key(source, allow))
            .cloned()
    }

    /// Follows the section of the configuration that now runs; `None` when it has none.
    pub fn configure(&self, options: Option<Options>, reach: Option<Reach>) {
        let mut state = lock(&self.state);
        let Some(options) = options else {
            for (_, loaded) in state.loaded.drain() {
                loaded.stop();
            }
            if let Some(flusher) = state.flusher.take() {
                flusher.abort();
            }
            state.options = None;
            state.rules = None;
            self.engine.store(None);
            drop(state);
            self.flush();
            return;
        };
        let options = Arc::new(options);
        if state
            .options
            .as_ref()
            .is_none_or(|previous| previous.path != options.path)
        {
            drop(state);
            self.flush();
            state = lock(&self.state);
            let file = options.path.as_ref().map(|path| path.join("stats.json"));
            let loaded = file.as_ref().and_then(|file| std::fs::read(file).ok());
            *lock(&self.stats) = match loaded {
                Some(text) => Stats::from_json(&text, options.retention.as_secs(), now()),
                None => Stats::new(options.retention.as_secs()),
            };
            state.stats_path = file;
        }
        lock(&self.stats).set_retention(options.retention.as_secs(), now());
        lock(&self.log).configure(options.log_size, options.log_file.clone());
        if state.flusher.is_none() && tokio::runtime::Handle::try_current().is_ok() {
            let me = Weak::clone(&self.me);
            state.flusher = Some(
                ours_api::task::spawn(async move {
                    loop {
                        tokio::time::sleep(FLUSH).await;
                        let Some(shared) = me.upgrade() else { return };
                        shared.flush();
                    }
                })
                .abort_handle(),
            );
        }

        let wanted: Vec<(String, Source, bool)> = options
            .every_list()
            .map(|(list, allow)| (loaded_key(&list.source, allow), list.source.clone(), allow))
            .collect();
        if reach.is_some() {
            state.reach = reach;
        }
        let mut previous = std::mem::take(&mut state.loaded);
        for (key, source, allow) in wanted {
            if state.loaded.contains_key(&key) {
                continue;
            }
            let earlier = match previous.remove(&key) {
                Some(loaded) if loaded.source == source => {
                    state.loaded.insert(key, loaded);
                    continue;
                }
                earlier => earlier,
            };
            let loaded = Loaded::new(source, allow);
            // Its update or `via` changed: the rules it has stay until new ones come.
            if let Some(earlier) = earlier {
                earlier.stop();
                loaded.compiled.store(earlier.compiled.load_full());
                let status = earlier.status();
                if status.updating {
                    loaded.wake.notify_one();
                }
                *lock(&loaded.status) = status;
            }
            if tokio::runtime::Handle::try_current().is_ok() {
                let task = ours_api::task::spawn(follow(
                    Weak::clone(&self.me),
                    Arc::clone(&loaded),
                    key.clone(),
                    state.reach.clone(),
                    options.path.clone(),
                ));
                *lock(&loaded.task) = Some(task.abort_handle());
            }
            state.loaded.insert(key, loaded);
        }
        for loaded in previous.into_values() {
            loaded.stop();
        }
        let rules_changed = state
            .rules
            .as_ref()
            .is_none_or(|(rules, _)| *rules != options.rules);
        if rules_changed {
            let compiled = Compiled::compile(options.rules.join("\n").into_bytes(), false);
            for warning in &compiled.warnings {
                warn!("adblock: rules[{}]: {}", warning.line - 1, warning.text);
            }
            state.rules = Some((options.rules.clone(), Arc::new(compiled)));
        }
        state.options = Some(options);
        self.refresh(&state);
    }

    /// Builds the filter again from the options and the lists compiled so far.
    fn refresh(&self, state: &State) {
        let Some(options) = &state.options else {
            return;
        };
        let mut lists = Vec::new();
        for (list, allow) in options.every_list() {
            if !list.enabled {
                continue;
            }
            let compiled = state
                .loaded
                .get(&loaded_key(&list.source, allow))
                .and_then(|loaded| loaded.compiled.load_full());
            if let Some(compiled) = compiled {
                lists.push(Active {
                    name: list.name.as_str().into(),
                    allow,
                    compiled,
                });
            }
        }
        if let Some((_, rules)) = &state.rules {
            lists.push(Active {
                name: crate::RULES.into(),
                allow: false,
                compiled: Arc::clone(rules),
            });
        }
        self.engine
            .store(Some(Arc::new(Engine::new(Arc::clone(options), lists))));
    }

    fn refreshed(&self) {
        let state = lock(&self.state);
        self.refresh(&state);
    }

    /// Downloads or reads again the lists `chosen` picks, but those on their way already; how
    /// many it started, or `None` when none was picked.
    pub fn update(&self, chosen: impl Fn(&List, bool) -> bool) -> Result<Option<usize>, String> {
        let state = lock(&self.state);
        let Some(options) = &state.options else {
            return Err("adblock is not configured".into());
        };
        let mut started = None;
        for (list, allow) in options.every_list() {
            if chosen(list, allow)
                && let Some(loaded) = state.loaded.get(&loaded_key(&list.source, allow))
            {
                *started.get_or_insert(0) += usize::from(loaded.wake());
            }
        }
        Ok(started)
    }

    /// The names of the lists of one source, as messages name it: an address may hold a token.
    fn names(&self, loaded: &Loaded) -> String {
        let state = lock(&self.state);
        let Some(options) = &state.options else {
            return String::new();
        };
        let names: Vec<&str> = options
            .every_list()
            .filter(|(list, allow)| {
                *allow == loaded.allow && list.source.key() == loaded.source.key()
            })
            .map(|(list, _)| list.name.as_str())
            .collect();
        names.join(", ")
    }

    /// Writes the statistics and the pending query log.
    pub fn flush(&self) {
        if let Err(error) = self.save_stats() {
            warn!("adblock: {error}");
        }
        lock(&self.log).flush();
    }

    fn save_stats(&self) -> Result<(), String> {
        let Some(path) = lock(&self.state).stats_path.clone() else {
            return Ok(());
        };
        let _saving = lock(&self.saving);
        let json = lock(&self.stats).to_json();
        path.parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| ours_journal::journal::replace(&path, json.as_bytes()).map(drop))
            .map_err(|error| format!("save statistics {}: {error}", path.display()))
    }

    /// Forgets the statistics and the query log, on disk as well.
    pub fn clear(&self) -> Result<(), String> {
        lock(&self.stats).clear();
        let log = lock(&self.log).clear();
        self.save_stats().and(log)
    }

    /// Takes a compiled list in, keeps it on disk, and filters with it.
    fn take(&self, loaded: &Loaded, compiled: Compiled, key: &str, path: Option<&Path>) {
        if let Some(path) = path {
            let file = cache_file(path, key);
            let written = file
                .parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| {
                    let mut bytes = Vec::new();
                    compiled.write(&mut bytes)?;
                    ours_journal::journal::replace(&file, &bytes).map(drop)
                });
            if let Err(error) = written {
                warn!("adblock: keep compiled list {}: {error}", file.display());
            }
        }
        let names = self.names(loaded);
        info!(
            "adblock: list `{names}`: {} rules, {} skipped",
            compiled.rules, compiled.skipped
        );
        for warning in &compiled.warnings {
            // A file may be any on the host: its lines are not quoted.
            let text = match &loaded.source {
                Source::Path(_) => warning.problem().0,
                Source::Url { .. } => &warning.text,
            };
            tracing::debug!("adblock: list `{names}`: line {}: {text}", warning.line);
        }
        loaded.compiled.store(Some(Arc::new(compiled)));
        self.refreshed();
    }
}

/// Downloads a list, or reads its file.
async fn fetch(source: &Source, reach: Option<&Reach>) -> Result<Vec<u8>, String> {
    match source {
        Source::Path(path) => {
            let path = path.clone();
            tokio::task::spawn_blocking(move || {
                std::fs::read(&path).map_err(|error| format!("read {}: {error}", path.display()))
            })
            .await
            .map_err(|error| error.to_string())?
        }
        Source::Url { url, via, .. } => {
            let reach = reach.ok_or("nothing to download through")?;
            if ours_http::Url::parse(url)?.https {
                reach.tls.require_available()?;
            }
            let outbound = ours_config::dial::download_through(
                "adblock",
                via.as_deref(),
                &reach.table,
                reach.dialers.as_ref(),
                reach.dns.clone(),
            )?;
            let tls = reach.tls.http(&OutboundTLSOptions {
                ..Default::default()
            })?;
            let client = ours_http::Client::new(tls, Vec::new());
            const MAX_LIST_BYTES: u64 = 32 << 20;
            let response = client
                .get_limited(
                    outbound.as_ref(),
                    url,
                    &[("User-Agent", ours_http::USER_AGENT)],
                    MAX_LIST_BYTES,
                )
                .await?;
            match response.status {
                200 => Ok(response.body),
                _ => Err(format!("unexpected status: {}", response.status_text)),
            }
        }
    }
}

/// Downloads or reads a list and, when its content changed, compiles it and filters with it.
#[expect(
    clippy::disallowed_methods,
    reason = "list ages are compared with file modification times, the host's wall time"
)]
async fn renew(
    shared: &Weak<Shared>,
    loaded: &Loaded,
    key: &str,
    reach: Option<&Reach>,
    path: Option<&Path>,
) -> Result<(), String> {
    let content = fetch(&loaded.source, reach).await?;
    let hash = crate::list::hash(&content);
    if loaded
        .compiled
        .load()
        .as_ref()
        .is_some_and(|compiled| compiled.hash == hash)
    {
        if let Some(path) = path {
            let _ = std::fs::File::options()
                .write(true)
                .open(cache_file(path, key))
                .and_then(|file| file.set_modified(SystemTime::now()));
        }
        return Ok(());
    }
    let allow = loaded.allow;
    let _compiling = COMPILING.acquire().await;
    let compiled = tokio::task::spawn_blocking(move || Compiled::compile(content, allow))
        .await
        .map_err(|error| format!("compile: {error}"))?;
    if let Some(shared) = shared.upgrade() {
        shared.take(loaded, compiled, key, path);
        ours_api::memory::purge();
    }
    Ok(())
}

/// Keeps one source compiled: from disk at first, then downloaded on its schedule or read again
/// when its file changes, and whenever woken.
#[expect(
    clippy::disallowed_methods,
    reason = "list ages are compared with file modification times, the host's wall time"
)]
async fn follow(
    shared: Weak<Shared>,
    loaded: Arc<Loaded>,
    key: String,
    reach: Option<Reach>,
    path: Option<PathBuf>,
) {
    if let Some(path) = path.as_ref().filter(|_| loaded.compiled.load().is_none()) {
        let file = cache_file(path, &key);
        let allow = loaded.allow;
        let read = tokio::task::spawn_blocking(move || {
            let modified = std::fs::metadata(&file)
                .and_then(|metadata| metadata.modified())
                .ok()?;
            let bytes = std::fs::read(&file).ok()?;
            Some((Compiled::read(&bytes, allow).ok()?, modified))
        })
        .await
        .ok()
        .flatten();
        if let Some((compiled, modified)) = read {
            loaded.compiled.store(Some(Arc::new(compiled)));
            lock(&loaded.status).updated = Some(modified);
            let Some(shared) = shared.upgrade() else {
                return;
            };
            shared.refreshed();
            ours_api::memory::purge();
        }
    }
    let watched = matches!(loaded.source, Source::Path(_));
    let mut watcher = match &loaded.source {
        Source::Path(file) => ours_net_sys::watch::Watcher::new(file)
            .map_err(|error| warn!("adblock: watch {}: {error}", file.display()))
            .ok(),
        Source::Url { .. } => None,
    };
    // A file is read at once, and so is a list that failed before its settings changed.
    let mut due = (watched || loaded.status().error.is_some()).then_some(Duration::ZERO);
    let mut failures = 0;
    loop {
        let wait = due
            .take()
            .unwrap_or_else(|| match (&loaded.source, loaded.status().updated) {
                (Source::Url { update, .. }, Some(updated)) => {
                    ours_clock::until_next(updated, *update, SystemTime::now())
                }
                (Source::Url { .. }, None) => Duration::ZERO,
                (Source::Path(_), _) => Duration::MAX,
            });
        if !wait.is_zero() {
            tokio::select! {
                () = tokio::time::sleep(wait.min(Duration::from_secs(365 * 24 * 3600))) => {}
                () = loaded.wake.notified() => {}
                result = async {
                    match &mut watcher {
                        Some(watcher) => watcher.changed().await,
                        None => std::future::pending().await,
                    }
                } => if result.is_err() {
                    watcher = None;
                },
            }
        }
        loaded.begin().await;
        let renewed = renew(&shared, &loaded, &key, reach.as_ref(), path.as_deref()).await;
        let Some(shared) = shared.upgrade() else {
            return;
        };
        let mut status = Status {
            updated: loaded.status().updated,
            ..Status::default()
        };
        match renewed {
            Ok(()) => {
                failures = 0;
                status.updated = Some(SystemTime::now());
            }
            Err(error) => {
                if let Source::Url { update, .. } = &loaded.source {
                    let retry = match loaded.compiled.load().as_ref() {
                        Some(_) => RETRY,
                        None => FIRST_RETRIES[failures.min(FIRST_RETRIES.len() - 1)],
                    };
                    due = Some(retry.min(*update));
                    failures += 1;
                }
                let names = shared.names(&loaded);
                match due {
                    Some(due) => {
                        status.next_try = Some(now() + due.as_secs());
                        warn!(
                            "adblock: list `{names}`: {error}; next try in {}s",
                            due.as_secs()
                        );
                    }
                    None => warn!("adblock: list `{names}`: {error}"),
                }
                status.error = Some(error);
            }
        }
        *lock(&loaded.status) = status;
    }
}

/// What the filter keeps of a query until it is answered.
struct Note {
    engine: Arc<Engine>,
    outcome: Outcome,
    hit: Option<Hit>,
    profile: Option<Arc<str>>,
    /// Why the query was not checked.
    reason: Option<Reason>,
}

fn client_of(metadata: Option<&Metadata>, anonymize: bool) -> (String, Option<String>) {
    let Some(metadata) = metadata else {
        return ("—".into(), None);
    };
    let address = metadata.source.ip().to_canonical();
    let address = if anonymize {
        querylog::anonymize(address)
    } else {
        address
    };
    let who = metadata
        .user()
        .map(|user| format!("{} · {user}", metadata.inbound));
    (address.to_string(), who)
}

impl Filter for Shared {
    fn check(&self, asked: &Asked<'_>) -> Checked {
        let Some(engine) = self.engine() else {
            return Checked::default();
        };
        let Some(question) = asked.message.questions.first() else {
            return Checked::default();
        };
        let profile = engine.profile(asked.metadata);
        let mut note = Note {
            engine: Arc::clone(&engine),
            outcome: Outcome::NotChecked,
            hit: None,
            profile: profile.map(|profile| Arc::clone(&profile.name)),
            reason: self.idle(&engine, profile),
        };
        if note.reason.is_some() {
            return Checked {
                answer: None,
                note: Some(Box::new(note)),
            };
        }
        let domain = question
            .name
            .domain()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let address = asked
            .metadata
            .map(|metadata| metadata.source.ip().to_canonical());
        let mut answer = None;
        note.outcome = match engine.verdict(&domain, question.qtype, address, profile) {
            Verdict::Pass => Outcome::Answered,
            Verdict::Allow(hit) => {
                note.hit = Some(hit);
                Outcome::Allowed
            }
            Verdict::Block(hit) => {
                note.hit = Some(hit);
                answer = Some(engine.blocked(asked.message));
                Outcome::Blocked
            }
            Verdict::Rewrite(hit, rewrites) => {
                note.hit = Some(hit);
                answer = Some(engine::rewritten(
                    asked.message,
                    &rewrites,
                    engine.options.blocked_ttl,
                ));
                Outcome::Rewritten
            }
        };
        Checked {
            answer,
            note: Some(Box::new(note)),
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the query log shares the host's time with the stats"
    )]
    fn answered(
        &self,
        asked: &Asked<'_>,
        checked: Checked,
        response: Option<&mut Message>,
        how: &Answered<'_>,
    ) {
        let note = checked.note.and_then(|note| note.downcast::<Note>().ok());
        let Some(engine) = note
            .as_ref()
            .map(|note| Arc::clone(&note.engine))
            .or_else(|| self.engine())
        else {
            return;
        };
        let Some(question) = asked.message.questions.first() else {
            return;
        };
        let mut outcome = note
            .as_ref()
            .map_or(Outcome::NotChecked, |note| note.outcome);
        let mut hit = note.as_ref().and_then(|note| note.hit.clone());
        let mut target = None;
        let (profile_name, reason) = match &note {
            Some(note) => (note.profile.clone(), note.reason),
            None => {
                let profile = engine.profile(asked.metadata);
                // Without an upstream a DNS rule answered: nothing was skipped.
                let skipped = asked.skipped && !asked.upstream.is_empty();
                (
                    profile.map(|profile| Arc::clone(&profile.name)),
                    self.idle(&engine, profile)
                        .or(skipped.then_some(Reason::Skipped)),
                )
            }
        };
        if how.error.is_some() {
            outcome = Outcome::Failed;
        }
        if outcome == Outcome::Answered
            && engine.options.check_answers
            && let Some(response) = response
        {
            let profile = engine.profile(asked.metadata);
            let address = asked
                .metadata
                .map(|metadata| metadata.source.ip().to_canonical());
            for (name, rtype) in engine::answer_targets(response) {
                if let Verdict::Block(found) = engine.verdict(&name, rtype, address, profile) {
                    *response = engine.blocked(asked.message);
                    outcome = Outcome::BlockedCname;
                    hit = Some(found);
                    target = Some(name);
                    break;
                }
            }
        }
        let domain = question
            .name
            .domain()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let (client, who) = client_of(asked.metadata, engine.options.anonymize_client);
        let who = match (profile_name, who) {
            (Some(name), Some(who)) => Some(format!("{who} · {name}")),
            (Some(name), None) => Some(name.to_string()),
            (None, who) => who,
        };
        let list = hit
            .as_ref()
            .and_then(|hit| engine.lists.get(hit.list))
            .map(|list| Arc::clone(&list.name));
        let micros = u64::try_from(how.elapsed.as_micros()).unwrap_or(u64::MAX);
        let stats_client = who
            .as_deref()
            .map_or_else(|| client.clone(), |who| format!("{client} · {who}"));
        lock(&self.stats).record(&Event {
            time: now(),
            domain: &domain,
            client: &stats_client,
            outcome,
            list: list.as_deref(),
            upstream: asked.upstream,
            micros,
            cached: how.cached,
        });
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_millis() as u64);
        lock(&self.log).push(Entry {
            time,
            client: client.into(),
            who: who.map(Into::into),
            name: domain.into(),
            qtype: question.qtype,
            outcome,
            rule: hit.map(|hit| hit.text.into()),
            list: list.map(|list| (*list).into()),
            target: target.map(Into::into),
            upstream: asked.upstream.into(),
            micros,
            cached: how.cached,
            reason,
        });
    }
}

impl ours_api::dispatch::Veto for Shared {
    fn refuse(&self, metadata: &Metadata) -> Option<String> {
        let engine = self.engine.load();
        let engine = engine.as_ref()?;
        if !engine.options.enforce_on_route || !self.active(engine) {
            return None;
        }
        let domain = match metadata.domain() {
            Some(domain) => domain.to_string(),
            None => match &metadata.destination {
                ours_api::Destination::Domain(domain, _) => domain.to_string(),
                ours_api::Destination::Socket(_) => return None,
            },
        };
        let profile = engine.profile(Some(metadata));
        if profile.is_some_and(|profile| !profile.enabled) {
            return None;
        }
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        match engine.verdict(
            &domain,
            ours_dns_types::message::TYPE_A,
            Some(metadata.source.ip().to_canonical()),
            profile,
        ) {
            Verdict::Block(hit) => Some(format!("adblock {}", hit.text)),
            _ => None,
        }
    }
}

/// The unit of the module: one per instance, through every reload.
pub struct Unit {
    shared: Arc<Shared>,
}

impl Default for Unit {
    fn default() -> Unit {
        Unit {
            shared: Shared::new(),
        }
    }
}

struct Next {
    shared: Arc<Shared>,
    options: Option<Options>,
    reach: Option<Reach>,
    no_dns: bool,
}

impl ours_api::Unit for Unit {
    fn build(&self, build: &mut ours_api::Build<'_>) -> Result<Box<dyn ours_api::Stage>, String> {
        let options = build.section::<Options>("adblock").cloned();
        let mut reach = None;
        if options.is_some() {
            let shared = Arc::clone(&self.shared);
            build.services.insert(Arc::clone(&shared));
            build.services.insert(Arc::new(ours_dns_types::filter::Hook(
                Arc::clone(&shared) as Arc<dyn Filter>
            )));
            build.services.insert(Arc::new(ours_api::dispatch::Vetoes(
                Arc::clone(&shared) as Arc<dyn ours_api::Veto>
            )));
            ours_api::admin::Admin::add(
                build.services,
                "adblock",
                Arc::new(crate::api::Endpoints(shared)),
            );
            reach = Some(Reach {
                table: build.services.require::<DialTable>()?,
                dialers: ours_config::dial::dialers(build.services)?,
                dns: Some(Arc::clone(build.dns)),
                tls: Tls::of(build.services)?,
            });
        }
        Ok(Box::new(Next {
            shared: Arc::clone(&self.shared),
            options,
            reach,
            no_dns: build
                .section::<ours_dns_types::options::DNSOptions>("dns")
                .is_none(),
        }))
    }

    fn close(&self) {
        self.shared.configure(None, None);
    }
}

impl ours_api::Stage for Next {
    fn commit(self: Box<Self>) {
        self.shared.no_dns.store(self.no_dns, Ordering::Relaxed);
        self.shared.configure(self.options, self.reach);
    }
}
