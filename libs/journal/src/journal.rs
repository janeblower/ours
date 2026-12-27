//! An append-only file of records, each with its length and CRC. Reading stops at the first
//! record that does not check out, so a write cut short loses only itself. Once the file grows
//! well past what its owner holds, it is written anew from the owner's snapshot.

use crate::lock;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tracing::warn;

const MAGIC: &[u8; 4] = b"SBCJ";
const VERSION: u8 = 1;
const HEADER: usize = 8;
/// Below this much growth a rewrite is not worth it.
const MIN_GROWTH: u64 = 64 * 1024;

/// What a journal holds, so one is never read as another: its owner's tag for it.
pub type Kind = u8;

/// Records that rebuild the owner's whole state when read back in order; `None` once the owner
/// is gone, so a journal is never rewritten empty behind it.
type Snapshot = Box<dyn Fn() -> Option<Vec<Vec<u8>>> + Send + Sync>;

pub struct Journal {
    path: PathBuf,
    kind: Kind,
    /// Every record goes to the file as it comes, not on the next flush.
    immediate: bool,
    state: Mutex<State>,
    snapshot: Mutex<Option<Snapshot>>,
    maintenance: Mutex<()>,
}

struct State {
    file: File,
    pending: Vec<u8>,
    /// The file's size with the pending records.
    size: u64,
    /// The file's size when it was last written anew.
    base: u64,
    damaged_tail: bool,
}

impl State {
    fn write_pending(&mut self, path: &Path) {
        if self.pending.is_empty() {
            return;
        }
        let offset = self.size - self.pending.len() as u64;
        let result = (|| {
            if self.damaged_tail {
                self.file.set_len(offset)?;
            }
            self.file.write_all_at(&self.pending, offset)
        })();
        if let Err(error) = result {
            warn!("write {}: {error}", path.display());
            self.size = offset;
            // If truncation fails too, truncate before the next append so that later records
            // never go behind the incomplete frame.
            self.damaged_tail = self.file.set_len(offset).is_err();
        } else {
            self.damaged_tail = false;
        }
        self.pending.clear();
    }
}

/// The records of the journal at `path`; none when there is no such file or it is not a
/// journal of this kind.
pub fn read(path: &Path, kind: Kind) -> Vec<Vec<u8>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => {
            warn!("read {}: {error}", path.display());
            return Vec::new();
        }
    };
    if bytes.len() < HEADER || &bytes[..4] != MAGIC || bytes[4] != VERSION || bytes[5] != kind {
        warn!(
            "{}: not a cache journal this version reads, starting empty",
            path.display()
        );
        return Vec::new();
    }
    let mut records = Vec::new();
    let mut rest = &bytes[HEADER..];
    while !rest.is_empty() {
        let Some(record) = next(&mut rest) else {
            warn!(
                "{}: dropped {} damaged bytes at the end",
                path.display(),
                rest.len()
            );
            break;
        };
        records.push(record.to_vec());
    }
    records
}

fn next<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, tail) = rest.split_first_chunk::<4>()?;
    let (crc, tail) = tail.split_first_chunk::<4>()?;
    let len = u32::from_le_bytes(*len) as usize;
    let record = tail.get(..len)?;
    if crc32fast::hash(record) != u32::from_le_bytes(*crc) {
        return None;
    }
    *rest = &tail[len..];
    Some(record)
}

fn frame(out: &mut Vec<u8>, record: &[u8]) {
    out.extend_from_slice(&(record.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc32fast::hash(record).to_le_bytes());
    out.extend_from_slice(record);
}

/// Writes `bytes` to a file next to `path`, then puts it in place, so a crash leaves the old file
/// or the new one whole. A file already at `path` passes its permissions and, where allowed, its
/// owner on; a new one is private. The returned file is open at its end.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<File> {
    replace_like(path, path, bytes)
}

/// [`replace`] with the permissions and the owner of the file at `like`, whatever the one at
/// `path` had: a copy is never open to more than what it copies.
pub fn replace_like(path: &Path, like: &Path, bytes: &[u8]) -> io::Result<File> {
    let mut temporary = path.as_os_str().to_owned();
    // `%` starts an escape in file names, and no escape goes on with `t`.
    temporary.push("%tmp");
    let temporary = PathBuf::from(temporary);
    let parent = path
        .parent()
        .filter(|directory| !directory.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let directory = File::open(parent)?;
    let previous = fs::metadata(like).ok();
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .truncate(true)
        .open(&temporary)?;
    let written = (|| {
        if let Some(previous) = &previous {
            // Only root may give a file away; anyone else keeps their own ownership.
            if let Err(error) = fchown(&file, Some(previous.uid()), Some(previous.gid())) {
                warn!("keep the owner of {}: {error}", path.display());
            }
            file.set_permissions(previous.permissions())?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if let Err(error) = written {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    // The rename already took effect. Keep using the new inode even if its name could not
    // be synced, so a live journal does not append to the unlinked old inode.
    if let Err(error) = directory.sync_all() {
        warn!("sync {}: {error}", parent.display());
    }
    Ok(file)
}

fn write_new(path: &Path, kind: Kind, records: &[Vec<u8>]) -> io::Result<(File, u64)> {
    let mut bytes =
        Vec::with_capacity(HEADER + records.iter().map(|record| record.len() + 8).sum::<usize>());
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&[VERSION, kind, 0, 0]);
    for record in records {
        frame(&mut bytes, record);
    }
    Ok((replace(path, &bytes)?, bytes.len() as u64))
}

impl Journal {
    /// A journal at `path` holding `records` and nothing else.
    pub fn create(
        path: PathBuf,
        kind: Kind,
        records: &[Vec<u8>],
        immediate: bool,
    ) -> io::Result<Journal> {
        let (file, size) = write_new(&path, kind, records)?;
        Ok(Journal {
            path,
            kind,
            immediate,
            state: Mutex::new(State {
                file,
                pending: Vec::new(),
                size,
                base: size,
                damaged_tail: false,
            }),
            snapshot: Mutex::new(None),
            maintenance: Mutex::new(()),
        })
    }

    /// What to write when the file has grown enough to be written anew.
    pub fn set_snapshot(
        &self,
        snapshot: impl Fn() -> Option<Vec<Vec<u8>>> + Send + Sync + 'static,
    ) {
        *lock(&self.snapshot) = Some(Box::new(snapshot));
    }

    pub fn append(&self, record: &[u8]) {
        let mut state = lock(&self.state);
        let before = state.pending.len();
        frame(&mut state.pending, record);
        state.size += (state.pending.len() - before) as u64;
        if self.immediate {
            state.write_pending(&self.path);
        }
    }

    pub fn flush(&self) {
        lock(&self.state).write_pending(&self.path);
    }

    fn grown(&self) -> bool {
        let state = lock(&self.state);
        state.size > state.base.saturating_mul(2).max(state.base + MIN_GROWTH)
    }

    /// Writes out what is pending, and the file anew if it has grown enough.
    pub fn tick(&self) {
        // A cache reload can hand one live journal to two flushers until the old cache drops.
        let _maintenance = lock(&self.maintenance);
        self.flush();
        if !self.grown() {
            return;
        }
        let records = lock(&self.snapshot)
            .as_ref()
            .and_then(|snapshot| snapshot());
        if let Some(records) = records {
            self.rewrite(&records);
        }
    }

    /// Replaces the file's records with `records`. Records appended meanwhile follow them: each
    /// sets what it names, so one the snapshot already holds changes nothing read again.
    pub fn rewrite(&self, records: &[Vec<u8>]) {
        let mut state = lock(&self.state);
        match write_new(&self.path, self.kind, records) {
            Ok((file, size)) => {
                state.file = file;
                state.base = size;
                state.damaged_tail = false;
                state.size = size + state.pending.len() as u64;
            }
            Err(error) => warn!("write {}: {error}", self.path.display()),
        }
        state.write_pending(&self.path);
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory of its own under the system's, gone with the test.
    struct Directory(PathBuf);

    impl std::ops::Deref for Directory {
        type Target = Path;

        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn directory(name: &str) -> Directory {
        let path = std::env::temp_dir().join(format!("ours-journal-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Directory(path)
    }

    fn records(values: &[&str]) -> Vec<Vec<u8>> {
        values
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect()
    }

    #[test]
    fn records_read_back_up_to_a_damaged_one() {
        let directory = directory("journal-damaged");
        let path = directory.join("log");
        let journal = Journal::create(path.clone(), 2, &records(&["a", "b"]), false).unwrap();
        journal.append(b"c");
        assert_eq!(
            read(&path, 2),
            records(&["a", "b"]),
            "pending until flushed"
        );
        journal.flush();
        assert_eq!(read(&path, 2), records(&["a", "b", "c"]));
        assert_eq!(read(&path, 1), records(&[]), "another kind");

        let mut bytes = fs::read(&path).unwrap();
        let whole = bytes.len();
        bytes.truncate(whole - 1);
        fs::write(&path, &bytes).unwrap();
        assert_eq!(read(&path, 2), records(&["a", "b"]), "cut short");
        bytes.truncate(whole);
        bytes.push(b'c');
        let last = bytes.len() - 2;
        bytes[last] ^= 1;
        fs::write(&path, &bytes).unwrap();
        assert_eq!(read(&path, 2), records(&["a", "b"]), "checksum");
        assert_eq!(read(&directory.join("missing"), 2), records(&[]));
    }

    #[test]
    fn an_append_recovers_after_an_incomplete_tail() {
        let dir = directory("append-after-damaged-tail");
        let path = dir.join("journal");
        let journal = Journal::create(path.clone(), 1, &records(&["first"]), true).unwrap();
        {
            let mut state = journal.state.lock().unwrap();
            // Simulate a short write whose initial rollback could not truncate the file.
            let offset = state.size;
            state.file.write_all_at(&[0xff; 32], offset).unwrap();
            state.damaged_tail = true;
        }

        journal.append(b"second");
        assert_eq!(read(&path, 1), records(&["first", "second"]));
        let expected_len = journal.state.lock().unwrap().size;
        assert_eq!(fs::metadata(&path).unwrap().len(), expected_len);
    }

    #[test]
    fn immediate_writes_and_drop_flushes() {
        let directory = directory("journal-immediate");
        let path = directory.join("log");
        let journal = Journal::create(path.clone(), 3, &[], true).unwrap();
        journal.append(b"x");
        assert_eq!(read(&path, 3), records(&["x"]));
        let journal = Journal::create(path.clone(), 3, &[], false).unwrap();
        journal.append(b"y");
        drop(journal);
        assert_eq!(read(&path, 3), records(&["y"]));
    }

    #[test]
    fn growth_writes_the_snapshot_and_what_came_after() {
        let directory = directory("journal-growth");
        let path = directory.join("log");
        let journal = Journal::create(path.clone(), 1, &[], false).unwrap();
        journal.set_snapshot(|| Some(records(&["state"])));
        let big = vec![b'z'; 1024];
        for _ in 0..63 {
            journal.append(&big);
        }
        journal.tick();
        assert_eq!(read(&path, 1).len(), 63, "not grown enough yet");
        journal.append(&big);
        journal.tick();
        assert_eq!(read(&path, 1), records(&["state"]));
        journal.append(b"after");
        journal.flush();
        assert_eq!(read(&path, 1), records(&["state", "after"]));
    }

    /// What was appended while the snapshot was taken is not in it.
    #[test]
    fn a_rewrite_keeps_the_records_still_pending() {
        let directory = directory("journal-pending");
        let path = directory.join("log");
        let journal = Journal::create(path.clone(), 1, &records(&["old"]), false).unwrap();
        journal.append(b"pending");
        journal.rewrite(&records(&["state"]));
        journal.append(b"after");
        journal.flush();
        assert_eq!(read(&path, 1), records(&["state", "pending", "after"]));
    }

    #[test]
    fn growth_keeps_the_file_once_the_owner_is_gone() {
        let directory = directory("journal-gone");
        let path = directory.join("log");
        let journal = Journal::create(path.clone(), 1, &[], false).unwrap();
        journal.set_snapshot(|| None);
        let big = vec![b'z'; 1024];
        for _ in 0..64 {
            journal.append(&big);
        }
        journal.tick();
        assert_eq!(read(&path, 1).len(), 64);
    }

    #[test]
    fn replace_keeps_the_permissions_of_the_file_it_replaces() {
        use std::os::unix::fs::PermissionsExt;
        let directory = directory("replace-mode");
        let path = directory.join("config.yaml");
        replace(&path, b"one").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        replace(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o640, "mode after replace: {mode:o}");
        assert_eq!(
            fs::read_dir(&*directory).unwrap().count(),
            1,
            "a temporary file is left"
        );
        let copy = directory.join("config.yaml.bak");
        fs::write(&copy, "older").unwrap();
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        replace_like(&copy, &path, b"two").unwrap();
        assert_eq!(fs::read(&copy).unwrap(), b"two");
        let mode = fs::metadata(&copy).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600, "mode of the copy: {mode:o}");
    }
}
