//! Watching a file for changes, as sing-box's `fswatch` does: the directory is watched rather
//! than the file, so a file replaced by a rename is still seen, and a burst of writes counts as
//! one change once it has been quiet for a moment.

use std::ffi::{OsStr, OsString};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::Duration;

use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use tokio::io::unix::AsyncFd;

/// fswatch's `DefaultWaitTimeout`.
const QUIET: Duration = Duration::from_millis(100);

pub struct Watcher {
    inotify: AsyncFd<OwnedFd>,
    target: Target,
}

enum Target {
    File(OsString),
    Directory(Option<fn(&OsStr) -> bool>),
}

impl Watcher {
    /// Watches `path`, which must be absolute; called inside the runtime that waits on it.
    pub fn new(path: &Path) -> io::Result<Watcher> {
        let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a file path",
            ));
        };
        Watcher::open(directory, Target::File(name.to_owned()))
    }

    /// Watches every file in the directory at `path`.
    pub fn directory(path: &Path) -> io::Result<Watcher> {
        Watcher::open(path, Target::Directory(None))
    }

    /// Watches files whose names pass the filter, including when a file leaves the directory.
    pub fn directory_matching(path: &Path, matches: fn(&OsStr) -> bool) -> io::Result<Watcher> {
        Watcher::open(path, Target::Directory(Some(matches)))
    }

    fn open(directory: &Path, target: Target) -> io::Result<Watcher> {
        let inotify = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)?;
        // fsnotify's Create and Write: what fswatch calls back on.
        let mut flags = WatchFlags::CREATE | WatchFlags::MOVED_TO | WatchFlags::MODIFY;
        if let Target::Directory(Some(_)) = target {
            flags |= WatchFlags::DELETE | WatchFlags::MOVED_FROM;
        }
        inotify::add_watch(&inotify, directory, flags)?;
        // `register`, which replaces `new`, is unsafe, and the workspace forbids unsafe code. What
        // it has the caller promise holds here: an `OwnedFd` owns the descriptor it hands out.
        #[allow(deprecated, reason = "the replacement requires unsafe code")]
        let inotify = AsyncFd::new(inotify)?;
        Ok(Watcher { inotify, target })
    }

    /// Waits for the file to be written or replaced and then left alone for a moment.
    pub async fn changed(&mut self) -> io::Result<()> {
        self.event().await?;
        loop {
            match tokio::time::timeout(QUIET, self.event()).await {
                Ok(result) => result?,
                Err(_) => return Ok(()),
            }
        }
    }

    /// Waits for an event about the file, or any file in the directory.
    async fn event(&mut self) -> io::Result<()> {
        let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
        loop {
            let mut ready = self.inotify.readable().await?;
            let found = ready.try_io(|inotify| {
                let mut events = inotify::Reader::new(inotify.get_ref(), &mut buffer);
                let mut found = false;
                // Read to `EAGAIN`: an event that matters returns, and a batch without one is
                // `WouldBlock`, which clears the readiness.
                loop {
                    match events.next() {
                        Ok(event) => found |= self.target.wants(&event),
                        Err(rustix::io::Errno::AGAIN) if found => return Ok(()),
                        Err(error) => return Err(io::Error::from(error)),
                    }
                }
            });
            match found {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }
}

impl Target {
    fn wants(&self, event: &inotify::Event<'_>) -> bool {
        let mask = event.events();
        let name = event
            .file_name()
            .map(|name| OsStr::from_bytes(name.to_bytes()));
        mask.contains(ReadFlags::QUEUE_OVERFLOW)
            || match self {
                Target::File(file) => name == Some(file.as_os_str()),
                Target::Directory(None) => true,
                Target::Directory(Some(matches)) => {
                    !mask.contains(ReadFlags::ISDIR) && name.is_some_and(matches)
                }
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
    }

    fn directory(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("ours-watch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn a_write_to_the_file_is_seen_and_one_to_another_is_not() {
        let dir = directory("file");
        let file = dir.join("config.json");
        runtime().block_on(async {
            let mut watcher = Watcher::new(&file).unwrap();
            std::fs::write(dir.join("other.json"), b"{}").unwrap();
            let other = tokio::time::timeout(Duration::from_millis(300), watcher.changed()).await;
            assert!(other.is_err(), "a write to another file counted: {other:?}");
            std::fs::write(&file, b"{}").unwrap();
            tokio::time::timeout(Duration::from_secs(5), watcher.changed())
                .await
                .expect("the write to the watched file was not seen")
                .unwrap();
        });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_directory_watch_filters_names_and_sees_removal() {
        let dir = directory("dir");
        std::fs::write(dir.join("a.srs"), b"x").unwrap();
        runtime().block_on(async {
            let mut watcher =
                Watcher::directory_matching(&dir, |name| name.as_bytes().ends_with(b".srs"))
                    .unwrap();
            std::fs::write(dir.join("b.txt"), b"x").unwrap();
            let other = tokio::time::timeout(Duration::from_millis(300), watcher.changed()).await;
            assert!(other.is_err(), "a filtered-out file counted: {other:?}");
            std::fs::remove_file(dir.join("a.srs")).unwrap();
            tokio::time::timeout(Duration::from_secs(5), watcher.changed())
                .await
                .expect("the removal was not seen")
                .unwrap();
        });
        std::fs::remove_dir_all(dir).unwrap();
    }
}
