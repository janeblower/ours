//! Watching a file for changes, as sing-box's `fswatch` does: the directory is watched rather
//! than the file, so a file replaced by a rename is still seen, and a burst of writes counts as
//! one change once it has been quiet for a moment.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::path::Path;
use std::time::Duration;

use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify};
use tokio::io::unix::AsyncFd;

/// fswatch's `DefaultWaitTimeout`.
const QUIET: Duration = Duration::from_millis(100);

struct Fd(Inotify);

impl AsRawFd for Fd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_fd().as_raw_fd()
    }
}

pub struct Watcher {
    inotify: AsyncFd<Fd>,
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
        let inotify = Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC)?;
        // fsnotify's Create and Write: what fswatch calls back on.
        let mut flags =
            AddWatchFlags::IN_CREATE | AddWatchFlags::IN_MOVED_TO | AddWatchFlags::IN_MODIFY;
        if let Target::Directory(Some(_)) = target {
            flags |= AddWatchFlags::IN_DELETE | AddWatchFlags::IN_MOVED_FROM;
        }
        inotify.add_watch(directory, flags)?;
        // `register`, which replaces `new`, is unsafe, and the workspace forbids unsafe code. What
        // it has the caller promise holds here: `Fd` owns the descriptor it hands out.
        #[allow(deprecated, reason = "the replacement requires unsafe code")]
        let inotify = AsyncFd::new(Fd(inotify))?;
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
        loop {
            let mut ready = self.inotify.readable().await?;
            let events = match ready
                .try_io(|inotify| inotify.get_ref().0.read_events().map_err(io::Error::from))
            {
                Ok(events) => events?,
                Err(_would_block) => continue,
            };
            if events.iter().any(|event| {
                event.mask.contains(AddWatchFlags::IN_Q_OVERFLOW)
                    || match &self.target {
                        Target::File(name) => event.name.as_ref() == Some(name),
                        Target::Directory(None) => true,
                        Target::Directory(Some(matches)) => {
                            !event.mask.contains(AddWatchFlags::IN_ISDIR)
                                && event.name.as_deref().is_some_and(matches)
                        }
                    }
            }) {
                return Ok(());
            }
        }
    }
}
