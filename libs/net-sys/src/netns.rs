//! Network namespaces: doing a system call with one as the current one.
//!
//! `setns` changes the calling thread only. Sockets take the namespace they were created in, so a
//! dial into a namespace is a socket made on a thread that entered it: the thread is dedicated to
//! that, and ends with the dial. A pooled thread would not: it would keep the namespace and run
//! whatever blocking work came next inside it, tokio's own `lookup_host` among it.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use rustix::io::Errno;
use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};

/// Where the kernel keeps named namespaces.
const NAMED: &str = "/var/run/netns";

/// The namespaces a configuration declares, by tag, and where each of them is.
#[derive(Debug, Default)]
pub struct Namespaces {
    paths: HashMap<String, PathBuf>,
}

impl Namespaces {
    pub fn new(paths: impl IntoIterator<Item = (String, PathBuf)>) -> Namespaces {
        Namespaces {
            paths: paths.into_iter().collect(),
        }
    }

    /// The path `name_or_path` means: a declared tag first, as sing-box's
    /// `NetworkNamespaceManager.ResolvePath` does, then a path as given when absolute, else the
    /// name of a namespace under `/var/run/netns`, as `ip netns` names them.
    pub fn resolve(&self, name_or_path: &str) -> PathBuf {
        if name_or_path.starts_with('/') {
            PathBuf::from(name_or_path)
        } else {
            self.paths
                .get(name_or_path)
                .cloned()
                .unwrap_or_else(|| PathBuf::from(NAMED).join(name_or_path))
        }
    }

    /// The namespace a listener's `netns` names, probed so that one the process cannot enter
    /// fails the build rather than the start; none when the field is empty.
    pub fn listen_path(&self, name_or_path: &str) -> Result<Option<PathBuf>, String> {
        if name_or_path.is_empty() {
            return Ok(None);
        }
        let path = self.resolve(name_or_path);
        probe(&path).map_err(|error| format!("netns: {error}"))?;
        Ok(Some(path))
    }
}

/// The path a `netns` field means when nothing is declared.
pub fn resolve(path_or_name: &str) -> PathBuf {
    Namespaces::default().resolve(path_or_name)
}

fn enter(path: &Path) -> io::Result<File> {
    // Opening the file needs no privilege; entering the namespace needs `CAP_SYS_ADMIN`.
    let file = File::open(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("open network namespace {}: {error}", path.display()),
        )
    })?;
    move_into_link_name_space(file.as_fd(), Some(LinkNameSpaceType::Network)).map_err(|error| {
        // `EINVAL` is the path naming something else than a network namespace, which is a
        // configuration mistake rather than a missing privilege.
        let kind = match error {
            Errno::INVAL => io::ErrorKind::InvalidInput,
            Errno::PERM | Errno::ACCESS => io::ErrorKind::PermissionDenied,
            _ => io::ErrorKind::Other,
        };
        let needs = match kind {
            io::ErrorKind::PermissionDenied => {
                "; entering a namespace needs CAP_SYS_ADMIN, which the systemd unit of the \
                 release grants only by a drop-in (docs/usage/install.md)"
            }
            _ => "",
        };
        io::Error::new(
            kind,
            format!("enter network namespace {}: {error}{needs}", path.display()),
        )
    })?;
    Ok(file)
}

/// Whether this process may enter `path`: done on a thread of its own, since entering cannot be
/// undone. A configuration that names a namespace it cannot enter fails here rather than dialing
/// in the root one.
pub fn probe(path: &Path) -> io::Result<()> {
    std::thread::Builder::new()
        .name("netns-probe".to_string())
        .spawn({
            let path = path.to_path_buf();
            move || enter(&path).map(drop)
        })?
        .join()
        .map_err(|_| io::Error::other("network namespace probe panicked"))?
}

/// Runs `f` on a thread that has entered `path` and returns what it made; the thread ends with it.
/// A socket made there belongs to that namespace from then on, wherever it is used.
pub fn call<T: Send + 'static>(
    path: &Path,
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    std::thread::Builder::new()
        .name("netns-dial".to_string())
        .spawn({
            let path = path.to_path_buf();
            move || {
                enter(&path)?;
                f()
            }
        })?
        .join()
        .map_err(|_| io::Error::other("network namespace dial panicked"))?
}

/// The same as [`call`], awaited: the work runs on a thread of its own, which ends with the call.
/// The caller's worker is free for the length of it, and no thread that entered the namespace is
/// left behind to take unrelated blocking work.
pub async fn call_async<T: Send + 'static>(
    path: PathBuf,
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("netns-dial".to_string())
        .spawn(move || {
            // A caller that stopped waiting has nobody left to read the result; the thread still ends
            // with the call, and the namespace goes with it.
            let _ = sender.send(entered(&path).and_then(|_| f()));
        })?;
    receiver
        .await
        .map_err(|_| io::Error::other("network namespace dial panicked"))?
}

/// Whether a test stands in for the system call, which it cannot make without `CAP_SYS_ADMIN`.
#[cfg(test)]
static SIMULATE_ENTRY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Makes namespace entry a no-op for the rest of the process: for tests of what runs on the
/// namespace thread, which need the thread, not the namespace.
#[cfg(test)]
pub(crate) fn simulate_entry() {
    SIMULATE_ENTRY.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The step `call_async` makes a thread take before running its work.
fn entered(path: &Path) -> io::Result<File> {
    #[cfg(test)]
    if SIMULATE_ENTRY.load(std::sync::atomic::Ordering::Relaxed) {
        return File::open("/dev/null");
    }
    enter(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_namespace_names_the_capability() {
        // Capabilities are a thread's own, and the probe's thread inherits them from this one.
        let error = std::thread::spawn(|| {
            use rustix::thread::{CapabilitySet, capabilities, set_capabilities};
            let mut sets = capabilities(None).unwrap();
            sets.effective.remove(CapabilitySet::SYS_ADMIN);
            set_capabilities(None, sets).unwrap();
            probe(Path::new("/proc/self/ns/net")).unwrap_err()
        })
        .join()
        .unwrap();
        assert!(
            error.kind() == io::ErrorKind::PermissionDenied
                && error.to_string().contains("CAP_SYS_ADMIN"),
            "{error}"
        );
    }

    #[test]
    fn a_name_resolves_under_the_named_directory() {
        let namespaces = Namespaces::new([("blue".to_string(), PathBuf::from("/run/netns/blue"))]);
        assert_eq!(namespaces.resolve("blue"), PathBuf::from("/run/netns/blue"));
        assert_eq!(resolve("blue"), PathBuf::from("/var/run/netns/blue"));
        assert_eq!(resolve("/proc/1/ns/net"), PathBuf::from("/proc/1/ns/net"));
    }

    #[test]
    fn a_listener_resolves_by_the_declared_namespaces() {
        let declared = Namespaces::new([(
            "blue".to_string(),
            PathBuf::from("/nonexistent/declared/blue"),
        )]);
        assert_eq!(
            declared.listen_path("blue").unwrap_err(),
            "netns: open network namespace /nonexistent/declared/blue: No such file or directory (os error 2)"
        );
        let undeclared = Namespaces::default().listen_path("blue").unwrap_err();
        assert!(
            undeclared.contains("/var/run/netns/blue"),
            "an undeclared name is an `ip netns` one, got: {undeclared}"
        );
        assert_eq!(declared.listen_path(""), Ok(None));
    }

    #[test]
    fn probing_a_namespace_that_is_not_there_says_so() {
        let error = probe(&resolve("/nonexistent/netns/probe")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_thread_runs_in_a_namespace_it_can_enter() {
        // Entering even the process's own namespace needs `CAP_SYS_ADMIN`; without it there is
        // nothing to check, and a container without privileges is a normal place to run tests.
        let pid = std::process::id();
        let own = PathBuf::from(format!("/proc/{pid}/ns/net"));
        let Ok(made) = call(&own, || std::net::UdpSocket::bind("127.0.0.1:0")) else {
            assert_eq!(
                probe(&own).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            return;
        };
        assert!(made.local_addr().is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_namespace_call_gets_a_thread_of_its_own() {
        // A pooled thread would keep the namespace after the call and run unrelated blocking work
        // inside it; the thread the work ran on is what tells the two apart.
        simulate_entry();
        let pooled = tokio::task::spawn_blocking(|| std::thread::current().id())
            .await
            .unwrap();
        let mut ids = Vec::new();
        for _ in 0..4 {
            let id = call_async(PathBuf::from("/simulated/ns"), || {
                Ok::<_, io::Error>(std::thread::current().id())
            })
            .await
            .unwrap();
            ids.push(id);
        }
        for id in &ids {
            assert_ne!(
                *id, pooled,
                "the namespace call ran on a pooled blocking thread, which keeps the namespace"
            );
        }
        let unique: std::collections::HashSet<_> = ids.iter().collect();
        assert_eq!(
            unique.len(),
            ids.len(),
            "one thread served more than one namespace call and would keep the namespace: {ids:?}"
        );
    }
}
