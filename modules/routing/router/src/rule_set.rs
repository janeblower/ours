//! Rule-sets (`route/rule/rule_set*.go` in sing-box 1.14.4): headless rules, from the
//! configuration itself, a source file or a binary one, that route rules match against by tag.
//!
//! The rules sit behind a swap: a rule-set that is updated takes its new rules in place, and the
//! route rules referring to it are not rebuilt. A local rule-set is read again whenever its file
//! changes, a remote one downloaded again on its interval; rules that fail to load leave the
//! ones before in place.

use std::any::Any;
use std::collections::HashMap;
#[cfg(feature = "rule-set-local")]
use std::path::{Path, PathBuf};
#[cfg(feature = "rule-set-local")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
#[cfg(feature = "rule-set-remote")]
use std::time::Duration;

use crate::options::RuleSet as RuleSetOptions;
#[cfg(any(
    feature = "rule-set-inline",
    feature = "rule-set-local",
    feature = "rule-set-remote"
))]
use crate::options::{DefaultHeadlessRule, HeadlessRule, LogicalHeadlessRule};
use arc_swap::ArcSwap;
use ours_api::{BoxFuture, Context, Outbounds, Updated};
#[cfg(feature = "rule-set-remote")]
use ours_http::Client;
use tokio::task::AbortHandle;
#[cfg(any(feature = "rule-set-local", feature = "rule-set-remote"))]
use tracing::error;

#[cfg(any(
    feature = "rule-set-inline",
    feature = "rule-set-local",
    feature = "rule-set-remote"
))]
use crate::Group;
#[cfg(any(
    feature = "rule-set-inline",
    feature = "rule-set-local",
    feature = "rule-set-remote"
))]
use crate::item::Item;
use crate::item::{Scope, Subject};
#[cfg(feature = "rule-set-remote")]
use crate::remote::Remote;
use crate::{Condition, GroupMatch, Groups};
#[cfg(feature = "rule-set-local")]
use ours_net_sys::watch::Watcher;

#[cfg(any(feature = "rule-set-local", feature = "rule-set-remote"))]
pub(crate) const TAG_PLACEHOLDER: &str = "{tag}";

pub struct RuleSet {
    pub(crate) tag: String,
    pub(crate) content: ArcSwap<Content>,
    source: Source,
    /// What keeps the rules up to date, once started.
    task: Mutex<Option<AbortHandle>>,
    validators: Mutex<Vec<Weak<Validator>>>,
}

enum Source {
    #[allow(
        dead_code,
        reason = "the shared rule-set view retains the tag in source-free builds"
    )]
    Inline,
    #[cfg(feature = "rule-set-local")]
    Local {
        path: PathBuf,
        format: Format,
        foreign: Foreign,
        /// The hash of the file whose rules are loaded: writing the same bytes again changes
        /// nothing.
        hash: AtomicU64,
    },
    #[cfg(feature = "rule-set-remote")]
    Remote(Box<Remote>),
}

/// The conditions other modules add, which a rule-set's rules name by the keys sing-box's
/// formats give them.
#[derive(Clone, Default)]
#[cfg_attr(
    not(any(
        feature = "rule-set-inline",
        feature = "rule-set-local",
        feature = "rule-set-remote"
    )),
    allow(
        dead_code,
        reason = "without a rule-set source no rules are read that name another module's conditions"
    )
)]
pub(crate) struct Foreign(pub(crate) Option<Arc<ours_api::Extensions>>);

impl Foreign {
    #[cfg_attr(
        not(any(
            feature = "rule-set-inline",
            feature = "rule-set-local",
            feature = "rule-set-remote"
        )),
        allow(dead_code, reason = "only the rule-set sources take the extensions")
    )]
    pub fn of(cx: &Context<'_>) -> Foreign {
        Foreign(cx.services.get::<ours_api::Extensions>())
    }

    #[cfg(any(
        feature = "rule-set-inline",
        feature = "rule-set-local",
        feature = "rule-set-remote"
    ))]
    fn push(&self, groups: &mut Groups, key: &str, values: &[String]) -> Result<(), String> {
        if values.is_empty() {
            return Ok(());
        }
        let entry = self
            .0
            .as_ref()
            .and_then(|extensions| extensions.get::<ours_api::rules::Entry>("conditions", key))
            .ok_or_else(|| format!("{key}: no module of this build reads the condition"))?;
        let values = values
            .iter()
            .map(|value| ours_json::Node::new(ours_json::Value::String(value.clone())))
            .collect();
        let condition = (entry.decode)(
            &ours_json::Node::new(ours_json::Value::Array(values)),
            &ours_route_api::rules::Detached(&[]),
        )
        .map_err(|error| error.message)?;
        groups.push(entry.group, Item::extension(condition));
        Ok(())
    }
}

/// What a rule-set file is read as: its format, and for a dat file the categories taken from it.
#[cfg(any(feature = "rule-set-local", feature = "rule-set-remote"))]
#[derive(Clone, Debug, Default)]
pub(crate) struct Format {
    pub name: String,
    #[cfg_attr(
        not(feature = "rule-set-dat"),
        allow(dead_code, reason = "only dat files have categories")
    )]
    pub category: Vec<String>,
}

#[cfg(any(feature = "rule-set-local", feature = "rule-set-remote"))]
impl Format {
    pub fn of(options: &RuleSetOptions) -> Format {
        Format {
            name: options.format.clone(),
            category: options.category.0.clone(),
        }
    }
}

/// A rule-set's rules as compiled.
pub(crate) struct Content {
    pub(crate) rules: Vec<Condition>,
    pub metadata: Metadata,
    /// What its conditions have looked up before the walk.
    pub(crate) needs: crate::RuleNeeds,
}

/// What kinds of conditions a rule-set's rules have (`RuleSetMetadata`): the DNS rules decide
/// their mode by it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Metadata {
    pub ip_cidr: bool,
    pub non_ip_cidr: bool,
    pub query_type: bool,
}

impl Metadata {
    #[cfg(any(
        feature = "rule-set-inline",
        feature = "rule-set-local",
        feature = "rule-set-remote"
    ))]
    fn of(rules: &[Condition]) -> Metadata {
        let mut metadata = Metadata::default();
        for rule in rules {
            match rule {
                Condition::Default(groups) => {
                    for (group, item) in &groups.items {
                        if matches!(group, Group::DestinationIp) {
                            metadata.ip_cidr = true;
                        } else {
                            metadata.non_ip_cidr = true;
                        }
                        metadata.query_type |= item.is_query_type();
                    }
                }
                Condition::Logical { rules, .. } => {
                    let inner = Metadata::of(rules);
                    metadata.ip_cidr |= inner.ip_cidr;
                    metadata.non_ip_cidr |= inner.non_ip_cidr;
                    metadata.query_type |= inner.query_type;
                }
            }
        }
        metadata
    }
}

/// Checks that rules referring to a rule-set can take it with new contents.
pub(crate) type Validator = dyn Fn(&str, Metadata) -> Result<(), String> + Send + Sync;

impl ours_api::RuleSet for RuleSet {
    fn as_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    fn start(self: Arc<Self>, _updated: Updated) -> BoxFuture<'static, Result<(), String>> {
        match &self.source {
            Source::Inline => {}
            // sing-box carries on without updates when the file cannot be watched.
            #[cfg(feature = "rule-set-local")]
            Source::Local { path, .. } => match Watcher::new(path) {
                Ok(watcher) => {
                    let task =
                        ours_api::task::spawn(watch(Arc::downgrade(&self), watcher, _updated));
                    self.keep(task.abort_handle());
                }
                Err(error) => error!("watch rule-set file {}: {error}", path.display()),
            },
            #[cfg(feature = "rule-set-remote")]
            Source::Remote(_) => return Box::pin(start_remote(self, _updated)),
        }
        Box::pin(async { Ok(()) })
    }

    fn close(&self) {
        let task = self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(task) = task {
            task.abort();
        }
    }

    fn attach_services(&self, _services: &ours_api::Services) {
        #[cfg(feature = "rule-set-remote")]
        if let Source::Remote(remote) = &self.source {
            remote.attach_cache(&self.tag, ours_api::cache::of(_services).as_ref());
        }
    }
}

/// How long a remote rule-set waits after each failed download in a row before it tries again,
/// never longer than its interval.
#[cfg(feature = "rule-set-remote")]
const RETRY: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(5 * 60),
    Duration::from_secs(30 * 60),
];

#[cfg(feature = "rule-set-remote")]
fn retry(failures: usize, interval: Duration) -> Duration {
    RETRY[failures.min(RETRY.len() - 1)].min(interval)
}

/// Loads a remote rule-set's first rules, then has them downloaded again on its interval. One the
/// network cannot reach yet starts empty, unlike in sing-box: a router up before its WAN must not
/// fail to start over it.
#[cfg(feature = "rule-set-remote")]
#[expect(
    clippy::disallowed_methods,
    reason = "rule set download times are compared with file times, the host's wall time"
)]
async fn start_remote(rule_set: Arc<RuleSet>, updated: Updated) -> Result<(), String> {
    let Source::Remote(remote) = &rule_set.source else {
        unreachable!("started as remote")
    };
    let client = Arc::clone(&remote.client);
    let (first, failures) = match remote.initial(&rule_set.tag, &client).await {
        Ok((content, downloaded)) => {
            rule_set.replace(content)?;
            // As sing-box: rules from `initial_path` are downloaded again right away.
            let first = downloaded
                .and_then(|downloaded| {
                    (downloaded + remote.interval)
                        .duration_since(std::time::SystemTime::now())
                        .ok()
                })
                .unwrap_or(Duration::ZERO);
            (first, 0)
        }
        Err(error) => {
            tracing::warn!(
                "rule-set {}: {error}; it matches nothing until a download succeeds",
                rule_set.tag
            );
            (retry(0, remote.interval), 1)
        }
    };
    let task = ours_api::task::spawn(update(
        Arc::downgrade(&rule_set),
        client,
        first,
        failures,
        updated,
    ));
    rule_set.keep(task.abort_handle());
    Ok(())
}

#[cfg(feature = "rule-set-remote")]
async fn update(
    rule_set: Weak<RuleSet>,
    client: Arc<Client>,
    first: Duration,
    mut failures: usize,
    updated: Updated,
) {
    let mut wait = first;
    loop {
        tokio::time::sleep(wait).await;
        let Some(rule_set) = rule_set.upgrade() else {
            return;
        };
        let Source::Remote(remote) = &rule_set.source else {
            return;
        };
        match remote.fetch(&rule_set.tag, &client).await {
            Ok(Some(content)) => match rule_set.replace(content) {
                Ok(()) => updated(),
                Err(error) => error!("update rule-set {}: {error}", rule_set.tag),
            },
            Ok(None) => {}
            Err(error) => {
                error!("fetch rule-set {}: {error}", rule_set.tag);
                wait = retry(failures, remote.interval);
                failures += 1;
                continue;
            }
        }
        failures = 0;
        wait = remote.interval;
    }
}

/// Reads the rule-set's file again each time it changes, while the rule-set is in use.
#[cfg(feature = "rule-set-local")]
async fn watch(rule_set: Weak<RuleSet>, mut watcher: Watcher, updated: Updated) {
    loop {
        if let Err(error) = watcher.changed().await {
            error!("watch rule-set file: {error}");
            return;
        }
        let Some(rule_set) = rule_set.upgrade() else {
            return;
        };
        let Source::Local {
            path,
            format,
            foreign,
            hash,
        } = &rule_set.source
        else {
            return;
        };
        let loaded = file_hash(path).and_then(|new| {
            if new == hash.load(Ordering::Relaxed) {
                return Ok(false);
            }
            rule_set.replace(load_file(path, format, foreign)?)?;
            hash.store(new, Ordering::Relaxed);
            Ok(true)
        });
        match loaded {
            Ok(true) => updated(),
            Ok(false) => {}
            Err(error) => error!("reload rule-set {}: {error}", rule_set.tag),
        }
    }
}

impl RuleSet {
    pub(crate) fn from_core(rule_set: Arc<dyn ours_api::RuleSet>) -> Arc<RuleSet> {
        rule_set
            .as_any()
            .downcast()
            .unwrap_or_else(|_| panic!("rule-sets come from this router"))
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[cfg(any(feature = "rule-set-local", feature = "rule-set-remote"))]
    fn keep(&self, task: AbortHandle) {
        *self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(task);
    }

    #[cfg(any(
        feature = "rule-set-inline",
        feature = "rule-set-local",
        feature = "rule-set-remote"
    ))]
    fn new(tag: &str, content: Content, source: Source) -> Arc<RuleSet> {
        Arc::new(RuleSet {
            tag: tag.to_string(),
            content: ArcSwap::from_pointee(content),
            source,
            task: Mutex::new(None),
            validators: Mutex::new(Vec::new()),
        })
    }

    pub fn metadata(&self) -> Metadata {
        self.content.load().metadata
    }

    pub(crate) fn add_validator(&self, validator: Weak<Validator>) {
        self.validators
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(validator);
    }

    /// Takes new rules unless the rules referring to the rule-set cannot run with them.
    #[cfg(any(feature = "rule-set-local", feature = "rule-set-remote"))]
    fn replace(&self, content: Content) -> Result<(), String> {
        let validators: Vec<Arc<Validator>> = {
            let mut validators = self
                .validators
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            validators.retain(|validator| validator.strong_count() > 0);
            validators.iter().filter_map(Weak::upgrade).collect()
        };
        for validator in validators {
            validator(&self.tag, content.metadata)?;
        }
        self.content.store(Arc::new(content));
        ours_api::memory::purge();
        Ok(())
    }
}

/// Builds the rule-set `tag` of `options`: one with several tags is built once for each.
pub fn build_rule_set(
    tag: &str,
    blocks: &ours_api::config::Blocks,
    outbounds: &Outbounds<'_>,
    cx: &Context<'_>,
) -> Result<Arc<dyn ours_api::RuleSet>, String> {
    build_from_options(tag, blocks.protocol()?, outbounds, cx)
}

/// The same from the option type, which is what this module decodes a rule-set into.
pub fn build_from_options(
    _tag: &str,
    options: &RuleSetOptions,
    _outbounds: &Outbounds<'_>,
    _cx: &Context<'_>,
) -> Result<Arc<dyn ours_api::RuleSet>, String> {
    match options.type_name.as_str() {
        #[cfg(feature = "rule-set-inline")]
        "" | "inline" => {
            if options.inline_options.rules.is_empty() {
                return Err("empty inline rule-set".to_string());
            }
            Ok(RuleSet::new(
                _tag,
                Content::from_source(&options.inline_options.rules, &Foreign::of(_cx))?,
                Source::Inline,
            ))
        }
        #[cfg(feature = "rule-set-local")]
        "local" => {
            let path = options.local_options.path.replace(TAG_PLACEHOLDER, _tag);
            let path = std::path::absolute(&path).map_err(|error| format!("{path}: {error}"))?;
            local(_tag, path, Format::of(options), Foreign::of(_cx))
        }
        // Empty until started.
        #[cfg(feature = "rule-set-remote")]
        "remote" => Ok(RuleSet::new(
            _tag,
            Content::new(Vec::new()),
            Source::Remote(Box::new(Remote::new(_tag, options, _outbounds, _cx)?)),
        )),
        other => Err(format!(
            "rule-set type `{other}` is unavailable in this build; available: {}",
            if AVAILABLE.is_empty() {
                "(none)".into()
            } else {
                AVAILABLE.join(", ")
            }
        )),
    }
}

#[cfg(feature = "rule-set-local")]
fn local(
    tag: &str,
    path: PathBuf,
    format: Format,
    foreign: Foreign,
) -> Result<Arc<dyn ours_api::RuleSet>, String> {
    let hash = file_hash(&path)?;
    let content = load_file(&path, &format, &foreign)?;
    Ok(RuleSet::new(
        tag,
        content,
        Source::Local {
            path,
            format,
            foreign,
            hash: AtomicU64::new(hash),
        },
    ))
}

#[cfg(feature = "rule-set-local")]
fn load_file(path: &Path, format: &Format, foreign: &Foreign) -> Result<Content, String> {
    let file =
        std::fs::File::open(path).map_err(|error| format!("open {}: {error}", path.display()))?;
    let content = Content::read(std::io::BufReader::new(file), format, foreign);
    ours_api::memory::purge();
    content
}

/// The FNV-1a hash of a file, read a piece at a time.
#[cfg(feature = "rule-set-local")]
fn file_hash(path: &Path) -> Result<u64, String> {
    let mut hash = Fnv::default();
    std::fs::File::open(path)
        .and_then(|mut file| std::io::copy(&mut file, &mut hash))
        .map_err(|error| format!("open {}: {error}", path.display()))?;
    Ok(hash.0)
}

/// FNV-1a: tells whether rules read or downloaded again are the ones already loaded.
#[cfg(any(feature = "rule-set-local", feature = "rule-set-remote"))]
struct Fnv(u64);

#[cfg(any(feature = "rule-set-local", feature = "rule-set-remote"))]
impl Default for Fnv {
    fn default() -> Fnv {
        Fnv(0xcbf2_9ce4_8422_2325)
    }
}

#[cfg(any(feature = "rule-set-local", feature = "rule-set-remote"))]
impl std::io::Write for Fnv {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = bytes.iter().fold(self.0, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
        });
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "rule-set-remote")]
pub(crate) fn hash(content: &[u8]) -> u64 {
    let mut hash = Fnv::default();
    std::io::Write::write_all(&mut hash, content).expect("a hash takes any bytes");
    hash.0
}

impl Content {
    /// A rule-set file's rules, in the format it is in.
    #[cfg(any(feature = "rule-set-local", feature = "rule-set-remote"))]
    pub(crate) fn load(
        bytes: &[u8],
        format: &Format,
        foreign: &Foreign,
    ) -> Result<Content, String> {
        match format.name.as_str() {
            "binary" | "dat" => Content::read(std::io::Cursor::new(bytes), format, foreign),
            _ => {
                let compat =
                    crate::options::parse_rule_set(bytes).map_err(|error| error.to_string())?;
                Content::from_source(&compat.options.rules, foreign)
            }
        }
    }

    /// The same from a reader, which a binary or dat file is taken from a piece at a time.
    #[cfg(any(feature = "rule-set-local", feature = "rule-set-remote"))]
    pub(crate) fn read(
        mut reader: impl std::io::BufRead + std::io::Seek,
        format: &Format,
        foreign: &Foreign,
    ) -> Result<Content, String> {
        match format.name.as_str() {
            #[cfg(feature = "rule-set-binary")]
            "binary" => Content::from_binary(ours_srs::read(reader)?, foreign),
            #[cfg(not(feature = "rule-set-binary"))]
            "binary" => Err("binary rule-sets are not built in (feature `rule-set-binary`)".into()),
            #[cfg(feature = "rule-set-dat")]
            "dat" => {
                let rules = crate::dat::rules(reader, &format.category)?;
                Content::from_binary(ours_srs::RuleSet { version: 2, rules }, foreign)
            }
            #[cfg(not(feature = "rule-set-dat"))]
            "dat" => Err("dat rule-sets are not built in (feature `rule-set-dat`)".into()),
            _ => {
                let mut bytes = Vec::new();
                reader
                    .read_to_end(&mut bytes)
                    .map_err(|error| error.to_string())?;
                Content::load(&bytes, format, foreign)
            }
        }
    }

    #[cfg(any(
        feature = "rule-set-inline",
        feature = "rule-set-local",
        feature = "rule-set-remote"
    ))]
    pub(crate) fn from_source(
        rules: &[HeadlessRule],
        foreign: &Foreign,
    ) -> Result<Content, String> {
        let rules = rules
            .iter()
            .enumerate()
            .map(|(index, rule)| {
                headless(rule, foreign)
                    .map_err(|error| format!("parse rule_set.rules.[{index}]: {error}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Content::new(rules))
    }

    #[cfg(any(
        feature = "rule-set-inline",
        feature = "rule-set-local",
        feature = "rule-set-remote"
    ))]
    fn new(rules: Vec<Condition>) -> Content {
        let needs = rules
            .iter()
            .fold(crate::RuleNeeds::default(), |needs, rule| {
                needs.or(rule.needs())
            });
        Content {
            metadata: Metadata::of(&rules),
            needs,
            rules,
        }
    }

    #[cfg(all(
        feature = "rule-set-binary",
        any(feature = "rule-set-local", feature = "rule-set-remote")
    ))]
    pub(crate) fn from_binary(
        rule_set: ours_srs::RuleSet,
        foreign: &Foreign,
    ) -> Result<Content, String> {
        let rules = rule_set
            .rules
            .into_iter()
            .enumerate()
            .map(|(index, rule)| {
                binary(rule, foreign)
                    .map_err(|error| format!("parse rule_set.rules.[{index}]: {error}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Content::new(rules))
    }

    /// The one rule that merges into the groups of a rule referring to this rule-set.
    pub(crate) fn mergeable(&self) -> Option<&Groups> {
        match &self.rules[..] {
            [Condition::Default(groups)] if !groups.invert && groups.rule_set.is_none() => {
                Some(groups)
            }
            _ => None,
        }
    }
}

/// The `rule_set` condition of a rule.
pub(crate) struct RuleSetItem {
    pub sets: Vec<Arc<RuleSet>>,
    pub match_source: bool,
    accept_empty: bool,
    pub description: String,
}

impl RuleSetItem {
    pub fn new(
        tags: &[String],
        match_source: bool,
        accept_empty: bool,
        rule_sets: &HashMap<&str, Arc<RuleSet>>,
    ) -> Result<RuleSetItem, String> {
        let sets = tags
            .iter()
            .map(|tag| {
                rule_sets
                    .get(tag.as_str())
                    .cloned()
                    .ok_or_else(|| format!("rule-set not found: {tag}"))
            })
            .collect::<Result<_, _>>()?;
        let description = match tags {
            [tag] => format!("rule_set={tag}"),
            _ => format!("rule_set=[{}]", tags.join(" ")),
        };
        Ok(RuleSetItem {
            sets,
            match_source,
            accept_empty,
            description,
        })
    }

    /// The rule-set and its rule that matched, given how the groups of the rule referring to
    /// them matched (`matchWithOuterGroups`).
    pub fn matches(
        &self,
        outer: GroupMatch,
        subject: &Subject<'_>,
        deferred: &mut u8,
    ) -> Option<(&str, usize)> {
        let scope = Scope {
            match_source: self.match_source,
            accept_empty: self.accept_empty,
        };
        let before = *deferred;
        let mut found = None;
        let mut gathered = 0;
        for set in &self.sets {
            *deferred = 0;
            let content = set.content.load();
            if let Some(branch) = content.mergeable() {
                if let Some(groups) = branch.evaluate(subject, scope, deferred) {
                    let merged = outer.merge(groups);
                    if merged.done() {
                        let left = *deferred & !merged.satisfied;
                        if left == 0 {
                            *deferred = before & !merged.satisfied;
                            return Some((set.tag.as_str(), 0));
                        }
                        found.get_or_insert((set.tag.as_str(), 0));
                        gathered |= left;
                    }
                }
                continue;
            }
            if outer.done()
                && let Some(index) = match_any(&content.rules, subject, scope, deferred)
            {
                if *deferred == 0 {
                    *deferred = before;
                    return Some((set.tag.as_str(), index));
                }
                found.get_or_insert((set.tag.as_str(), index));
                gathered |= *deferred;
            }
        }
        *deferred = before;
        if found.is_some() {
            *deferred |= gathered;
        }
        found
    }

    pub fn needs(&self) -> crate::RuleNeeds {
        self.sets
            .iter()
            .fold(crate::RuleNeeds::default(), |needs, set| {
                needs.or(set.content.load().needs)
            })
    }

    pub fn uses(&self, tag: &str) -> bool {
        self.sets.iter().any(|set| set.tag == tag)
    }

    /// Whether any of its rule-sets has destination address conditions (`ContainsDestinationIPCIDRRule`).
    pub fn has_destination_ip(&self) -> bool {
        !self.match_source && self.sets.iter().any(|set| set.metadata().ip_cidr)
    }
}

/// sing-box's `matchAnyHeadlessRule`: the first rule that matches without deferring, else the
/// first that matched.
fn match_any(
    rules: &[Condition],
    subject: &Subject<'_>,
    scope: Scope,
    deferred: &mut u8,
) -> Option<usize> {
    let before = *deferred;
    let mut found = None;
    let mut gathered = 0;
    for (index, rule) in rules.iter().enumerate() {
        *deferred = 0;
        if rule.eval(subject, scope, deferred) {
            if *deferred == 0 {
                *deferred = before;
                return Some(index);
            }
            found.get_or_insert(index);
            gathered |= *deferred;
        }
    }
    *deferred = before;
    if found.is_some() {
        *deferred |= gathered;
    }
    found
}

/// The conditions headless rules may have that this build cannot match on yet.
#[cfg(any(
    feature = "rule-set-inline",
    feature = "rule-set-local",
    feature = "rule-set-remote"
))]
fn unsupported(rule: &DefaultHeadlessRule) -> Option<String> {
    let set = [
        (
            !rule.package_name.is_empty(),
            "package_name",
            "only supported on Android",
        ),
        (
            !rule.package_name_regex.is_empty(),
            "package_name_regex",
            "only supported on Android",
        ),
        (
            rule.network_is_expensive,
            "network_is_expensive",
            "the host does not report metered networks",
        ),
        (
            rule.network_is_constrained,
            "network_is_constrained",
            "the host does not report constrained networks",
        ),
        (
            !rule.wifi_ssid.is_empty(),
            "wifi_ssid",
            "Wi-Fi state is only supported on Android, Apple platforms and Windows",
        ),
        (
            !rule.wifi_bssid.is_empty(),
            "wifi_bssid",
            "Wi-Fi state is only supported on Android, Apple platforms and Windows",
        ),
        (
            rule.network_interface_address.is_some(),
            "network_interface_address",
            "not implemented yet",
        ),
        (
            !rule.default_interface_address.is_empty(),
            "default_interface_address",
            "not implemented yet",
        ),
    ];
    set.into_iter()
        .find(|(present, _, _)| *present)
        .map(|(_, name, reason)| format!("{name}: {reason}"))
}

#[cfg(any(
    feature = "rule-set-inline",
    feature = "rule-set-local",
    feature = "rule-set-remote"
))]
fn valid_headless(rule: &HeadlessRule) -> bool {
    match rule.type_name.as_str() {
        "logical" => valid_logical(&rule.logical_options),
        _ => {
            DefaultHeadlessRule {
                invert: false,
                ..rule.default_options.clone()
            } != DefaultHeadlessRule::default()
        }
    }
}

#[cfg(any(
    feature = "rule-set-inline",
    feature = "rule-set-local",
    feature = "rule-set-remote"
))]
fn valid_logical(rule: &LogicalHeadlessRule) -> bool {
    !rule.rules.is_empty() && rule.rules.iter().all(valid_headless)
}

/// `NewHeadlessRule`.
#[cfg(any(
    feature = "rule-set-inline",
    feature = "rule-set-local",
    feature = "rule-set-remote"
))]
fn headless(rule: &HeadlessRule, foreign: &Foreign) -> Result<Condition, String> {
    if !valid_headless(rule) {
        return Err("missing conditions".to_string());
    }
    match rule.type_name.as_str() {
        "logical" => {
            let raw = &rule.logical_options;
            let and = match raw.mode.as_str() {
                "and" => true,
                "or" => false,
                mode => return Err(format!("unknown logical mode: {mode}")),
            };
            let rules = raw
                .rules
                .iter()
                .enumerate()
                .map(|(index, rule)| {
                    headless(rule, foreign).map_err(|error| format!("sub rule[{index}]: {error}"))
                })
                .collect::<Result<_, _>>()?;
            Ok(Condition::Logical {
                and,
                rules,
                invert: raw.invert,
            })
        }
        _ => headless_default(&rule.default_options, foreign),
    }
}

/// `NewDefaultHeadlessRule`, in its order.
#[cfg(any(
    feature = "rule-set-inline",
    feature = "rule-set-local",
    feature = "rule-set-remote"
))]
fn headless_default(raw: &DefaultHeadlessRule, foreign: &Foreign) -> Result<Condition, String> {
    if let Some(reason) = unsupported(raw) {
        return Err(reason);
    }
    let mut groups = Groups::new(raw.invert);
    if !raw.query_type.is_empty() {
        groups.push(Group::Each, Item::query_type(&raw.query_type)?);
    }
    if !raw.network.is_empty() {
        groups.push(Group::Each, Item::network(&raw.network)?);
    }
    if !raw.domain.is_empty() || !raw.domain_suffix.is_empty() {
        groups.push(
            Group::DestinationAddress,
            Item::domain(&raw.domain, &raw.domain_suffix)?,
        );
    }
    if !raw.domain_keyword.is_empty() {
        groups.push(
            Group::DestinationAddress,
            Item::domain_keyword(&raw.domain_keyword)?,
        );
    }
    if !raw.domain_regex.is_empty() {
        let item = Item::domain_regex(&raw.domain_regex)
            .map_err(|error| format!("domain_regex: {error}"))?;
        groups.push(Group::DestinationAddress, item);
    }
    if !raw.source_ip_cidr.is_empty() {
        let item = Item::cidr(true, &raw.source_ip_cidr)
            .map_err(|error| format!("source_ip_cidr: {error}"))?;
        groups.push(Group::SourceAddress, item);
    }
    if !raw.ip_cidr.is_empty() {
        groups.push(
            Group::DestinationIp,
            Item::cidr(false, &raw.ip_cidr).map_err(|error| format!("ip_cidr: {error}"))?,
        );
    }
    ports(
        &mut groups,
        &raw.source_port,
        &raw.source_port_range,
        &raw.port,
        &raw.port_range,
    )?;
    foreign.push(&mut groups, "process_name", &raw.process_name)?;
    foreign.push(&mut groups, "process_path", &raw.process_path)?;
    foreign.push(&mut groups, "process_path_regex", &raw.process_path_regex)?;
    if !raw.network_type.is_empty() {
        groups.push(Group::Each, Item::network_type(&raw.network_type)?);
    }
    Ok(Condition::Default(groups))
}

#[cfg(any(
    feature = "rule-set-inline",
    feature = "rule-set-local",
    feature = "rule-set-remote"
))]
fn ports(
    groups: &mut Groups,
    source: &[u16],
    source_ranges: &[String],
    port: &[u16],
    ranges: &[String],
) -> Result<(), String> {
    if !source.is_empty() {
        groups.push(Group::SourcePort, Item::ports(true, source)?);
    }
    if !source_ranges.is_empty() {
        let item = Item::port_ranges(true, source_ranges)
            .map_err(|error| format!("source_port_range: {error}"))?;
        groups.push(Group::SourcePort, item);
    }
    if !port.is_empty() {
        groups.push(Group::DestinationPort, Item::ports(false, port)?);
    }
    if !ranges.is_empty() {
        groups.push(
            Group::DestinationPort,
            Item::port_ranges(false, ranges).map_err(|error| format!("port_range: {error}"))?,
        );
    }
    Ok(())
}

/// A rule read from a binary rule-set, compiled as `NewHeadlessRule` compiles it.
#[cfg(all(
    feature = "rule-set-binary",
    any(feature = "rule-set-local", feature = "rule-set-remote")
))]
fn binary(rule: ours_srs::Rule, foreign: &Foreign) -> Result<Condition, String> {
    match rule {
        ours_srs::Rule::Logical(logical) => {
            if logical.rules.is_empty() {
                return Err("missing conditions".to_string());
            }
            let rules = logical
                .rules
                .into_iter()
                .enumerate()
                .map(|(index, rule)| {
                    binary(rule, foreign).map_err(|error| format!("sub rule[{index}]: {error}"))
                })
                .collect::<Result<_, _>>()?;
            Ok(Condition::Logical {
                and: logical.and,
                rules,
                invert: logical.invert,
            })
        }
        ours_srs::Rule::Default(raw) => binary_default(*raw, foreign),
    }
}

#[cfg(all(
    feature = "rule-set-binary",
    any(feature = "rule-set-local", feature = "rule-set-remote")
))]
fn binary_default(raw: ours_srs::DefaultRule, foreign: &Foreign) -> Result<Condition, String> {
    let unsupported = [
        (
            !raw.package_name.is_empty(),
            "package_name",
            "only supported on Android",
        ),
        (
            !raw.package_name_regex.is_empty(),
            "package_name_regex",
            "only supported on Android",
        ),
        (
            raw.network_is_expensive,
            "network_is_expensive",
            "the host does not report metered networks",
        ),
        (
            raw.network_is_constrained,
            "network_is_constrained",
            "the host does not report constrained networks",
        ),
        (
            !raw.wifi_ssid.is_empty(),
            "wifi_ssid",
            "Wi-Fi state is only supported on Android, Apple platforms and Windows",
        ),
        (
            !raw.wifi_bssid.is_empty(),
            "wifi_bssid",
            "Wi-Fi state is only supported on Android, Apple platforms and Windows",
        ),
        (
            !raw.network_interface_address.is_empty(),
            "network_interface_address",
            "not implemented yet",
        ),
        (
            !raw.default_interface_address.is_empty(),
            "default_interface_address",
            "not implemented yet",
        ),
    ];
    if let Some((_, name, reason)) = unsupported.iter().find(|(present, _, _)| *present) {
        return Err(format!("{name}: {reason}"));
    }
    let mut groups = Groups::new(raw.invert);
    if !raw.query_type.is_empty() {
        let types: Vec<_> = raw
            .query_type
            .iter()
            .map(|&value| ours_api::options::DNSQueryType(value))
            .collect();
        groups.push(Group::Each, Item::query_type(&types)?);
    }
    if !raw.network.is_empty() {
        groups.push(Group::Each, Item::network(&raw.network)?);
    }
    if let Some(matcher) = raw.domain {
        groups.push(Group::DestinationAddress, Item::domain_matcher(matcher)?);
    }
    if !raw.domain_keyword.is_empty() {
        groups.push(
            Group::DestinationAddress,
            Item::domain_keyword(&raw.domain_keyword)?,
        );
    }
    if !raw.domain_regex.is_empty() {
        let item = Item::domain_regex(&raw.domain_regex)
            .map_err(|error| format!("domain_regex: {error}"))?;
        groups.push(Group::DestinationAddress, item);
    }
    if let Some(set) = raw.source_ip_cidr {
        groups.push(Group::SourceAddress, Item::cidr_set(true, set)?);
    }
    if let Some(set) = raw.ip_cidr {
        groups.push(Group::DestinationIp, Item::cidr_set(false, set)?);
    }
    ports(
        &mut groups,
        &raw.source_port,
        &raw.source_port_range,
        &raw.port,
        &raw.port_range,
    )?;
    foreign.push(&mut groups, "process_name", &raw.process_name)?;
    foreign.push(&mut groups, "process_path", &raw.process_path)?;
    foreign.push(&mut groups, "process_path_regex", &raw.process_path_regex)?;
    if !raw.network_type.is_empty() {
        // The binary format writes interface types as bytes, in the order `InterfaceType` names
        // them.
        let kinds: Vec<ours_api::options::InterfaceType> = raw
            .network_type
            .iter()
            .filter_map(|&byte| match byte {
                0 => Some(ours_api::options::InterfaceType::WIFI),
                1 => Some(ours_api::options::InterfaceType::Cellular),
                2 => Some(ours_api::options::InterfaceType::Ethernet),
                3 => Some(ours_api::options::InterfaceType::Other),
                _ => None,
            })
            .collect();
        groups.push(Group::Each, Item::network_type(&kinds)?);
    }
    if let Some(matcher) = raw.adguard_domain {
        groups.push(Group::DestinationAddress, Item::adguard(matcher)?);
    }
    if groups.items.is_empty() {
        return Err("missing conditions".to_string());
    }
    Ok(Condition::Default(groups))
}

/// Rule-set sources compiled into the router.
pub const AVAILABLE: &[&str] = &[
    #[cfg(feature = "rule-set-inline")]
    "inline",
    #[cfg(feature = "rule-set-local")]
    "local",
    #[cfg(feature = "rule-set-remote")]
    "remote",
];

#[cfg(all(test, feature = "rule-set-local"))]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn the_same_bytes_written_again_are_not_an_update() {
        let dir =
            std::env::temp_dir().join(format!("ours-router-rule-set-hash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.json");
        let rules = |suffix: &str| {
            format!(r#"{{"version": 3, "rules": [{{"domain_suffix": "{suffix}"}}]}}"#)
        };
        std::fs::write(&path, rules("a.example")).unwrap();
        let format = Format {
            name: "source".to_string(),
            ..Default::default()
        };
        let rule_set = local("s", path.clone(), format, Foreign::default()).unwrap();
        let updates = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&updates);
        Arc::clone(&rule_set)
            .start(Arc::new(move || {
                counted.fetch_add(1, Ordering::Relaxed);
            }))
            .await
            .unwrap();
        for (suffix, want) in [("a.example", 0), ("b.example", 1), ("b.example", 1)] {
            std::fs::write(&path, rules(suffix)).unwrap();
            // Past the watcher's quiet time.
            tokio::time::sleep(Duration::from_millis(400)).await;
            assert_eq!(
                updates.load(Ordering::Relaxed),
                want,
                "after writing {suffix}"
            );
        }
        rule_set.close();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
