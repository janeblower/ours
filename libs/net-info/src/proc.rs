//! Which process owns a socket, from `/proc`: the executable path it runs, and the uid that owns
//! it.
//!
//! A socket inode is found by walking `/proc/<pid>/fd`; the owning uid comes from the socket
//! table itself (`inet_diag`), because a process may have dropped privileges after opening the
//! socket. The walk may start at the uid the kernel reported and, when that finds nothing, cover
//! every user, as sing-box does: a socket keeps the uid it was opened with, and the process that
//! holds it may no longer run as that uid.
//!
//! The directory the table is read from is a parameter, so the parser is tested on fixtures.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The uid of every process, rather than one user's.
pub const ALL_USERS: u32 = u32::MAX;

/// What a process is: the executables that hold the socket, and the user names that map from its
/// uid.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Process {
    pub uid: u32,
    pub user: Option<String>,
    pub paths: Vec<String>,
}

/// The name a rule's `process_name` matches: the last component of the executable path.
pub fn executable_name(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

/// Parses the target of a `/proc/<pid>/fd/*` symlink: `socket:[1234]` is the inode, anything else
/// is not a socket.
pub fn socket_inode(link: &[u8]) -> Option<u32> {
    let rest = link.strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    if rest.is_empty() || rest.iter().any(|byte| !byte.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(rest).ok()?.parse().ok()
}

fn is_pid(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit())
}

/// The uid a process runs as, from `/proc/<pid>/status`'s `Uid:` line. The effective one is taken,
/// as it is what owns `/proc/<pid>` and what the kernel reports for the sockets the process
/// opens; `None` for a status without one, which is a process the caller is not allowed to read.
pub fn parse_uid(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("Uid:") {
            return value.split_whitespace().nth(1)?.parse().ok();
        }
    }
    None
}

/// The executable a process runs, from `/proc/<pid>/exe`; `(deleted)` is dropped, as sing-box
/// does, so the path is the one that can still be matched.
pub fn parse_exe(link: &str) -> String {
    link.strip_suffix(" (deleted)").unwrap_or(link).to_string()
}

/// What the user database says about the uid; read from `/etc/passwd` directly, as a static build
/// has no `getpwuid` worth trusting and a name is all the rule needs.
pub fn parse_passwd(uid: u32, passwd: &str) -> Option<String> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _password = fields.next()?;
        let parsed: u32 = fields.next()?.parse().ok()?;
        (parsed == uid && !name.is_empty()).then(|| name.to_string())
    })
}

fn process_uid(path: &Path) -> Option<u32> {
    let status = std::fs::read_to_string(path.join("status")).ok()?;
    parse_uid(&status)
}

type ProcessPaths = HashMap<u32, Vec<Arc<str>>>;

/// As sing-box's Linux searcher: cache a uid's socket owners for one second,
/// refreshing immediately on a miss so a newly opened connection is visible.
/// The caller still resolves the live socket's inode and uid through inet_diag.
#[derive(Default)]
pub(crate) struct Cache {
    entries: HashMap<u32, (Instant, ProcessPaths)>,
}

impl Cache {
    pub(crate) fn process(
        &mut self,
        root: &Path,
        inode: u32,
        uid: u32,
    ) -> io::Result<Option<Process>> {
        for scan_uid in [uid, ALL_USERS] {
            let hit = self
                .entries
                .get(&scan_uid)
                .filter(|(when, _)| when.elapsed() < Duration::from_secs(1))
                .and_then(|(_, paths)| paths.get(&inode));
            let paths = if let Some(paths) = hit {
                paths.clone()
            } else {
                let paths = snapshot_paths(root, scan_uid)?;
                let found = paths.get(&inode).cloned().unwrap_or_default();
                if self.entries.len() >= 64
                    && !self.entries.contains_key(&scan_uid)
                    && let Some(oldest) = self
                        .entries
                        .iter()
                        .min_by_key(|(_, (when, _))| *when)
                        .map(|(uid, _)| *uid)
                {
                    self.entries.remove(&oldest);
                }
                self.entries.insert(scan_uid, (Instant::now(), paths));
                found
            };
            if !paths.is_empty() {
                let user = std::fs::read_to_string("/etc/passwd")
                    .ok()
                    .and_then(|passwd| parse_passwd(uid, &passwd));
                return Ok(Some(Process {
                    uid,
                    user,
                    paths: paths.iter().map(ToString::to_string).collect(),
                }));
            }
            if uid == ALL_USERS {
                break;
            }
        }
        Ok(None)
    }
}

fn snapshot_paths(root: &Path, uid: u32) -> io::Result<ProcessPaths> {
    let mut processes = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(is_pid) {
            processes.push(entry.path());
        }
    }
    processes.sort();
    let mut paths: ProcessPaths = HashMap::new();
    for path in processes {
        if uid != ALL_USERS && process_uid(&path) != Some(uid) {
            continue;
        }
        let Ok(descriptors) = std::fs::read_dir(path.join("fd")) else {
            continue;
        };
        let Ok(exe) = std::fs::read_link(path.join("exe")) else {
            continue;
        };
        let exe: Arc<str> = Arc::from(parse_exe(&exe.to_string_lossy()));
        for descriptor in descriptors.flatten() {
            let Ok(link) = std::fs::read_link(descriptor.path()) else {
                continue;
            };
            if let Some(inode) = socket_inode(link.as_os_str().as_encoded_bytes()) {
                let owners = paths.entry(inode).or_default();
                if !owners.contains(&exe) {
                    owners.push(Arc::clone(&exe));
                }
            }
        }
    }
    Ok(paths)
}

/// The root `/proc` is read from, which the environment may move for a namespace of its own.
pub fn proc_root() -> PathBuf {
    PathBuf::from("/proc")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("ours-net-info-proc-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn process(root: &Path, pid: &str, uid: u32, exe: &str, sockets: &[u32]) {
        let path = root.join(pid);
        fs::create_dir_all(path.join("fd")).unwrap();
        fs::write(
            path.join("status"),
            format!("Name:\ttest\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        std::os::unix::fs::symlink(exe, path.join("exe")).unwrap();
        for (index, inode) in sockets.iter().enumerate() {
            std::os::unix::fs::symlink(
                format!("socket:[{inode}]"),
                path.join("fd").join(index.to_string()),
            )
            .unwrap();
        }
        // A descriptor that is not a socket, which the walk must pass over.
        std::os::unix::fs::symlink("/dev/null", path.join("fd").join("9")).unwrap();
    }

    #[test]
    fn cache_refreshes_a_miss_and_expires_paths() {
        let root = fixture("cache");
        process(&root, "11", 1000, "/usr/bin/first", &[42]);
        let mut cache = Cache::default();
        assert_eq!(
            cache.process(&root, 42, 1000).unwrap().unwrap().paths,
            ["/usr/bin/first"]
        );
        // A uid snapshot is a bulk cache: another new socket must be found immediately.
        process(&root, "22", 1000, "/usr/bin/second", &[43]);
        assert_eq!(
            cache.process(&root, 43, 1000).unwrap().unwrap().paths,
            ["/usr/bin/second"]
        );
        std::fs::remove_file(root.join("22/exe")).unwrap();
        std::os::unix::fs::symlink("/usr/bin/changed", root.join("22/exe")).unwrap();
        cache.entries.get_mut(&1000).unwrap().0 = Instant::now() - Duration::from_secs(2);
        assert_eq!(
            cache.process(&root, 43, 1000).unwrap().unwrap().paths,
            ["/usr/bin/changed"]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cache_preserves_multiple_paths_and_privilege_drop_fallback() {
        let root = fixture("cache-owners");
        process(&root, "11", 1000, "/usr/bin/first", &[42]);
        process(&root, "22", 1000, "/usr/bin/second", &[42]);
        let mut cache = Cache::default();
        let result = cache.process(&root, 42, 0).unwrap().unwrap();
        assert_eq!(result.uid, 0);
        assert_eq!(result.paths, ["/usr/bin/first", "/usr/bin/second"]);
        assert_eq!(
            cache.process(&root, 42, 0).unwrap().unwrap().paths,
            result.paths
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_socket_link_is_read_as_its_inode() {
        assert_eq!(socket_inode(b"socket:[1234]"), Some(1234));
        assert_eq!(socket_inode(b"socket:[]"), None);
        assert_eq!(socket_inode(b"socket:[12a4]"), None);
        assert_eq!(socket_inode(b"/dev/null"), None);
        assert_eq!(socket_inode(b"pipe:[12]"), None);
    }

    #[test]
    fn the_uid_comes_from_the_effective_id_not_the_real_one() {
        assert_eq!(
            parse_uid("Name:\tx\nUid:\t1000\t1001\t1002\t1003\n"),
            Some(1001)
        );
        assert_eq!(parse_uid("Name:\tx\nUid:\t0\t0\t0\t0\n"), Some(0));
        assert_eq!(parse_uid("Name:\tx\n"), None);
    }

    #[test]
    fn a_deleted_executable_keeps_the_path_it_had() {
        assert_eq!(parse_exe("/usr/bin/curl"), "/usr/bin/curl");
        assert_eq!(parse_exe("/usr/bin/curl (deleted)"), "/usr/bin/curl");
    }

    #[test]
    fn a_process_name_is_the_last_component() {
        assert_eq!(executable_name("/usr/bin/curl"), "curl");
        assert_eq!(executable_name("curl"), "curl");
    }

    #[test]
    fn a_pid_that_is_not_a_number_is_skipped() {
        let root = fixture("pids");
        process(&root, "self", 1000, "/usr/bin/curl", &[70]);
        process(&root, "40", 1000, "/usr/bin/true", &[70]);
        assert_eq!(
            Cache::default()
                .process(&root, 70, ALL_USERS)
                .unwrap()
                .unwrap()
                .paths,
            ["/usr/bin/true"]
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_user_name_comes_from_passwd_by_uid() {
        let passwd =
            "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n";
        assert_eq!(parse_passwd(0, passwd).as_deref(), Some("root"));
        assert_eq!(parse_passwd(65534, passwd).as_deref(), Some("nobody"));
        assert_eq!(parse_passwd(1000, passwd), None);
    }

    #[test]
    fn a_process_of_no_socket_is_an_answer_not_an_error() {
        let root = fixture("none");
        process(&root, "50", 1000, "/usr/bin/curl", &[80]);
        assert_eq!(Cache::default().process(&root, 81, 1000).unwrap(), None);
        fs::remove_dir_all(root).unwrap();
    }
}
