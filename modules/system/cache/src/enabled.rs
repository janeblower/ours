//! The cache file (`experimental/cachefile` in sing-box 1.14.4), in a format of its own: `path`
//! names a directory, not a bbolt database. Whoever owns a piece of state keeps it in memory and
//! has it written down behind them, so nothing waits on the disk to answer.
//!
//! In the directory:
//! - `lock`, locked while a process uses the directory;
//! - `fakeip/<server>`, the journal of a fakeip server's table, shared by every `cache_id` as
//!   sing-box shares it;
//! - `<scope>/dns` and `<scope>/rdrc`, journals of DNS answers and of rejected responses;
//! - `<scope>/rule-set/<tag>`, a remote rule-set as last downloaded;
//! - `<scope>/subscription/<name>`, a subscription as last downloaded, which the subscriptions
//!   module keeps there itself;
//!
//! where `<scope>` is `default`, or `id-<cache_id>`. Names are escaped to stay one file name.

#[path = "preferences.rs"]
mod preferences;

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

use ours_api::cache::{Cache, Journal, SavedRuleSet, Snapshot, Store};
use ours_config::options::CacheFileOptions;
use ours_journal::saved::{self, file_name};
use ours_journal::{Encoder, journal};
use tracing::warn;

/// What a journal holds, so one is never read as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    FakeIp = 1,
    Dns = 2,
    Rdrc = 3,
    Preferences = 4,
}

/// sing-box's default `rdrc_timeout`.
const RDRC_TIMEOUT: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const FLUSH_INTERVAL: Duration =
    Duration::from_secs(ours_config::defaults::FAKEIP_FLUSH_INTERVAL_SECS);
const STORE_RDRC: &str = "`store_rdrc` cache file option is deprecated";

const RULE_SET_MAGIC: [u8; 4] = *b"SBCR";

impl Drop for CacheFile {
    fn drop(&mut self) {
        if !(self.created && *self.discarded.get_mut()) {
            return;
        }
        // The writer renames journals into the directory: it stops before the directory goes.
        self.flusher = mpsc::channel().0;
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
        if let Err(error) = fs::remove_dir_all(&self.root) {
            warn!("remove cache directory {}: {error}", self.root.display());
        }
    }
}

/// The directory's lock: one process at a time writes there.
struct Lock {
    root: PathBuf,
    _file: File,
}

pub struct CacheFile {
    options: CacheFileOptions,
    root: PathBuf,
    scope: PathBuf,
    /// None when the directory is only read.
    lock: Option<Arc<Lock>>,
    rdrc_timeout: Option<Duration>,
    immediate: bool,
    journals: Arc<Mutex<Vec<Weak<Written>>>>,
    preferences: Arc<preferences::Preferences>,
    /// Dropping it stops the thread that writes the journals out.
    flusher: mpsc::Sender<()>,
    writer: Option<JoinHandle<()>>,
    /// The directory did not exist before this cache file: a configuration that never ran
    /// takes it away again.
    created: bool,
    discarded: AtomicBool,
}

/// Locks `root`, and says whether it had to be created; `read_only` does neither.
fn lock(root: &Path, read_only: bool) -> Result<(Option<Arc<Lock>>, bool), String> {
    let mut created = false;
    match fs::metadata(root) {
        Ok(metadata) if !metadata.is_dir() => {
            return Err(format!(
                "cache file {}: not a directory, and ours keeps its cache in one: remove it or set another path",
                root.display()
            ));
        }
        Ok(_) if read_only => return Ok((None, false)),
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if read_only {
                return Ok((None, false));
            }
            fs::create_dir_all(root)
                .map_err(|error| format!("create cache directory {}: {error}", root.display()))?;
            created = true;
        }
        Err(error) => return Err(format!("cache file {}: {error}", root.display())),
    }
    let path = root.join("lock");
    let file = File::create(&path).map_err(|error| format!("open {}: {error}", path.display()))?;
    match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok((
            Some(Arc::new(Lock {
                root: root.to_path_buf(),
                _file: file,
            })),
            created,
        )),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(format!(
            "cache file {}: used by another process",
            root.display()
        )),
        Err(error) => Err(format!("lock {}: {error}", path.display())),
    }
}

impl CacheFile {
    /// Opens the directory `options` name. A `previous` cache file of the same directory hands
    /// over its lock, as it belongs to this process.
    pub fn open(
        options: &CacheFileOptions,
        previous: Option<&CacheFile>,
    ) -> Result<Arc<CacheFile>, String> {
        let (root, scope) = saved::directory(&options.path, &options.cache_id)?;
        let held = previous
            .and_then(|previous| previous.lock.as_ref())
            .filter(|lock| lock.root == root);
        let (lock, created) = match held {
            Some(held) => (Some(Arc::clone(held)), false),
            None => lock(&root, options.read_only)?,
        };
        if options.store_rdrc {
            warn!("{STORE_RDRC}");
        }
        let rdrc_timeout = options
            .store_rdrc
            .then(|| options.rdrc_timeout.positive().unwrap_or(RDRC_TIMEOUT));
        let interval = match &options.fakeip_flush_interval {
            Some(interval) => interval.positive().unwrap_or(Duration::ZERO),
            None => FLUSH_INTERVAL,
        };
        let preferences = previous
            .filter(|p| p.scope == scope)
            .map(|p| Arc::clone(&p.preferences))
            .unwrap_or_else(|| {
                preferences::Preferences::load(journal::read(
                    &scope.join("preferences"),
                    Kind::Preferences as u8,
                ))
            });
        let journals: Arc<Mutex<Vec<Weak<Written>>>> = Arc::default();
        let (flusher, stop) = mpsc::channel();
        let flushed = Arc::clone(&journals);
        // With every record written as it comes, the thread only writes journals anew.
        let tick = if interval.is_zero() {
            FLUSH_INTERVAL
        } else {
            interval
        };
        let writer = std::thread::Builder::new()
            .name("cache-file".to_string())
            .spawn(move || {
                loop {
                    let stopped =
                        matches!(stop.recv_timeout(tick), Err(RecvTimeoutError::Disconnected));
                    for journal in live(&flushed) {
                        journal.0.tick();
                    }
                    if stopped {
                        return;
                    }
                }
            })
            .map_err(|error| format!("start cache file writer: {error}"))?;
        let built = Arc::new(CacheFile {
            options: options.clone(),
            root,
            scope,
            lock,
            rdrc_timeout,
            immediate: interval.is_zero(),
            journals,
            preferences,
            flusher,
            writer: Some(writer),
            created,
            discarded: AtomicBool::new(false),
        });
        if let Some(journal) = built.preferences.journal.get() {
            ours_api::lock(&built.journals).push(Arc::downgrade(journal));
        } else {
            let owner: Arc<dyn Snapshot> = Arc::clone(&built.preferences) as _;
            if let Some(journal) = built.open_journal(
                built.scope.join("preferences"),
                Kind::Preferences,
                &owner.snapshot(),
                Arc::downgrade(&owner),
            ) {
                let _ = built.preferences.journal.set(journal);
            }
        }
        Ok(built)
    }

    /// The configuration that opened it will not run: what it created goes once it is dropped.
    pub fn discard(&self) {
        self.discarded.store(true, Ordering::Relaxed);
    }

    pub fn options(&self) -> &CacheFileOptions {
        &self.options
    }

    fn path(&self, store: Store<'_>) -> (PathBuf, Kind) {
        match store {
            Store::FakeIp(tag) => (self.root.join("fakeip").join(file_name(tag)), Kind::FakeIp),
            Store::Dns => (self.scope.join("dns"), Kind::Dns),
            Store::Rdrc => (self.scope.join("rdrc"), Kind::Rdrc),
        }
    }

    fn open_journal(
        &self,
        path: PathBuf,
        kind: Kind,
        records: &[Vec<u8>],
        owner: Weak<dyn Snapshot>,
    ) -> Option<Arc<Written>> {
        if self.options.read_only {
            return None;
        }
        let created = path
            .parent()
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|()| {
                journal::Journal::create(path.clone(), kind as u8, records, self.immediate)
            });
        match created {
            Ok(journal) => {
                journal.set_snapshot(move || owner.upgrade().map(|owner| owner.snapshot()));
                let journal = Arc::new(Written(journal));
                let mut journals = ours_api::lock(&self.journals);
                journals.retain(|journal| journal.strong_count() > 0);
                journals.push(Arc::downgrade(&journal));
                Some(journal)
            }
            Err(error) => {
                warn!("open {}: {error}", path.display());
                None
            }
        }
    }

    fn rule_set_path(&self, tag: &str) -> PathBuf {
        self.scope.join("rule-set").join(file_name(tag))
    }

    /// Writes out every journal's pending records.
    pub fn flush(&self) {
        for journal in live(&self.journals) {
            journal.0.flush();
        }
    }
}

/// A journal of the cache file as the contract hands it out.
pub(crate) struct Written(journal::Journal);

impl Journal for Written {
    fn append(&self, record: &[u8]) {
        self.0.append(record);
    }
}

impl Cache for CacheFile {
    fn store_fakeip(&self) -> bool {
        self.options.store_fakeip
    }

    fn rdrc_timeout(&self) -> Option<Duration> {
        self.rdrc_timeout
    }

    fn store_dns(&self) -> bool {
        self.options.store_dns
    }

    fn load(&self, store: Store<'_>) -> Vec<Vec<u8>> {
        let (path, kind) = self.path(store);
        journal::read(&path, kind as u8)
    }

    fn journal(
        &self,
        store: Store<'_>,
        records: &[Vec<u8>],
        owner: Weak<dyn Snapshot>,
    ) -> Option<Arc<dyn Journal>> {
        let (path, kind) = self.path(store);
        self.open_journal(path, kind, records, owner)
            .map(|journal| journal as Arc<dyn Journal>)
    }

    fn load_rule_set(&self, tag: &str) -> Option<SavedRuleSet> {
        saved::load(&self.rule_set_path(tag), RULE_SET_MAGIC, |fields| {
            Some(SavedRuleSet {
                updated: fields.time()?,
                etag: fields.str()?.to_string(),
                url: fields.str()?.to_string(),
                content: fields.bytes()?.to_vec(),
            })
        })
    }

    fn save_rule_set(&self, tag: &str, saved: &SavedRuleSet) -> Result<(), String> {
        if self.options.read_only {
            return Ok(());
        }
        let fields = Encoder::new()
            .time(saved.updated)
            .str(&saved.etag)
            .str(&saved.url)
            .bytes(&saved.content)
            .finish();
        saved::save(&self.rule_set_path(tag), RULE_SET_MAGIC, &fields)
    }

    fn load_selected(&self, group: &str) -> Option<String> {
        self.preferences.selected(group)
    }
    /// Queues a selection for the existing cache flusher; does not block the data path on disk.
    fn store_selected(&self, group: &str, selected: &str) {
        self.preferences.save_selected(group, selected);
    }
}

fn live(journals: &Mutex<Vec<Weak<Written>>>) -> Vec<Arc<Written>> {
    ours_api::lock(journals)
        .iter()
        .filter_map(Weak::upgrade)
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;

    /// An empty directory of its own for a test.
    pub fn directory(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("ours-cache-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn options(path: &Path) -> CacheFileOptions {
        CacheFileOptions {
            enabled: true,
            path: path.display().to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn one_process_at_a_time_and_a_reload_keeps_the_lock() {
        let root = directory("lock").join("cache");
        let first = CacheFile::open(&options(&root), None).unwrap();
        // flock locks are per open file, so a second open in this process stands for another.
        let error = CacheFile::open(&options(&root), None).err().unwrap();
        assert!(error.ends_with("used by another process"), "{error}");
        let reloaded = CacheFile::open(
            &CacheFileOptions {
                store_dns: true,
                ..options(&root)
            },
            Some(&first),
        )
        .unwrap();
        drop(first);
        assert!(reloaded.store_dns());
        assert!(
            CacheFile::open(&options(&root), None).is_err(),
            "still held by the reloaded one"
        );
    }

    /// A configuration that never ran takes back the directory it made, never one it found.
    #[test]
    fn a_discarded_cache_removes_only_a_directory_of_its_own() {
        let root = directory("discard");
        let (fresh, kept) = (root.join("fresh"), root.join("kept"));
        let discarded = CacheFile::open(&options(&fresh), None).unwrap();
        discarded.discard();
        drop(discarded);
        assert!(!fresh.exists(), "what it created is left behind");

        let first = CacheFile::open(&options(&kept), None).unwrap();
        first.store_selected("group", "one");
        first.flush();
        let handed = CacheFile::open(&options(&kept), Some(&first)).unwrap();
        handed.discard();
        drop((first, handed));
        let again = CacheFile::open(&options(&kept), None).unwrap();
        again.discard();
        drop(again);
        let read = CacheFile::open(&options(&kept), None).unwrap();
        assert_eq!(read.load_selected("group").as_deref(), Some("one"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_reader_beside_the_owner_leaves_the_directory_as_it_is() {
        let root = directory("reader");
        let path = root.join("cache");
        let read_only = CacheFileOptions {
            read_only: true,
            ..options(&path)
        };
        let saved = SavedRuleSet {
            content: b"rules".to_vec(),
            updated: UNIX_EPOCH,
            etag: String::new(),
            url: String::new(),
        };
        let reader = CacheFile::open(&read_only, None).unwrap();
        assert_eq!(reader.load_rule_set("a"), None);
        reader.save_rule_set("a", &saved).unwrap();
        drop(reader);
        assert!(!path.exists(), "the directory was created");

        let owner = CacheFile::open(&options(&path), None).unwrap();
        owner.save_rule_set("a", &saved).unwrap();
        owner.store_selected("group", "one");
        owner.flush();
        let preferences = fs::read(path.join("default/preferences")).unwrap();
        let reader = CacheFile::open(&read_only, None).unwrap();
        assert_eq!(reader.load_rule_set("a"), Some(saved.clone()));
        assert_eq!(reader.load_selected("group").as_deref(), Some("one"));
        reader.save_rule_set("b", &saved).unwrap();
        reader.store_selected("group", "two");
        let nobody: Arc<dyn Snapshot> = Arc::new(Nothing);
        assert!(
            reader
                .journal(Store::Dns, &[], Arc::downgrade(&nobody))
                .is_none()
        );
        reader.discard();
        drop(reader);
        assert_eq!(owner.load_rule_set("b"), None);
        assert!(owner.load(Store::Dns).is_empty());
        assert_eq!(
            fs::read(path.join("default/preferences")).unwrap(),
            preferences
        );
    }

    #[test]
    fn a_sing_box_cache_is_refused() {
        let root = directory("bbolt").join("cache.db");
        fs::write(&root, b"bbolt").unwrap();
        let error = CacheFile::open(&options(&root), None).err().unwrap();
        assert!(error.contains("not a directory"), "{error}");
    }

    #[test]
    fn rule_sets_are_kept_per_cache_id() {
        let root = directory("rule-set");
        let saved = SavedRuleSet {
            content: b"rules".to_vec(),
            updated: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            etag: "\"e\"".to_string(),
            url: "https://example.com/a.srs".to_string(),
        };
        let cache = CacheFile::open(&options(&root), None).unwrap();
        assert_eq!(cache.load_rule_set("a/b"), None);
        cache.save_rule_set("a/b", &saved).unwrap();
        assert_eq!(cache.load_rule_set("a/b"), Some(saved));
        let other = CacheFile::open(
            &CacheFileOptions {
                cache_id: "x".to_string(),
                ..options(&root)
            },
            Some(&cache),
        )
        .unwrap();
        assert_eq!(other.load_rule_set("a/b"), None);

        let path = cache.rule_set_path("a/b");
        let mut bytes = fs::read(&path).unwrap();
        bytes[6] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert_eq!(cache.load_rule_set("a/b"), None, "damaged");
    }

    /// Files as the cache wrote them before the contract named it.
    const OLD_RULE_SET: &[u8] = b"SBCR\x01\x00\xf1Se\x00\x00\x00\x00\x03\x00\x00\x00\"e\"\x19\x00\x00\x00https://example.com/a.srs\x05\x00\x00\x00rulesL\x91\x10\xd0";
    const OLD_PREFERENCES: &[u8] = b"SBCJ\x01\x04\x00\x00\x0f\x00\x00\x00?\x81*\xa6\x01\x05\x00\x00\x00proxy\x01\x00\x00\x00b\x0b\x00\x00\x00\x8b\xeb^?\x00\x06\x00\x00\x00global";

    #[test]
    fn files_written_before_are_read() {
        let root = directory("old");
        let scope = root.join("default");
        fs::create_dir_all(scope.join("rule-set")).unwrap();
        fs::write(scope.join("rule-set").join("geosite%2Fcn"), OLD_RULE_SET).unwrap();
        fs::write(scope.join("preferences"), OLD_PREFERENCES).unwrap();
        let cache = CacheFile::open(&options(&root), None).unwrap();
        let saved = SavedRuleSet {
            content: b"rules".to_vec(),
            updated: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            etag: "\"e\"".to_string(),
            url: "https://example.com/a.srs".to_string(),
        };
        assert_eq!(cache.load_rule_set("geosite/cn"), Some(saved.clone()));
        // An older version reads what this one writes.
        cache.save_rule_set("new", &saved).unwrap();
        assert_eq!(fs::read(cache.rule_set_path("new")).unwrap(), OLD_RULE_SET);
        assert_eq!(cache.load_selected("proxy").as_deref(), Some("b"));
    }

    struct Nothing;

    impl Snapshot for Nothing {
        fn snapshot(&self) -> Vec<Vec<u8>> {
            Vec::new()
        }
    }

    #[test]
    fn journals_are_written_behind_and_flushed() {
        let root = directory("flush");
        let cache = CacheFile::open(&options(&root), None).unwrap();
        let owner: Arc<dyn Snapshot> = Arc::new(Nothing);
        let journal = cache
            .journal(
                Store::FakeIp("fake"),
                &[b"a".to_vec()],
                Arc::downgrade(&owner),
            )
            .unwrap();
        journal.append(b"b");
        assert_eq!(cache.load(Store::FakeIp("fake")), vec![b"a".to_vec()]);
        cache.flush();
        assert_eq!(
            cache.load(Store::FakeIp("fake")),
            vec![b"a".to_vec(), b"b".to_vec()]
        );
        assert!(root.join("fakeip").join("fake").exists());
        assert!(cache.load(Store::Dns).is_empty());
    }
}
