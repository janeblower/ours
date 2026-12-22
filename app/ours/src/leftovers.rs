//! What a process that died leaves in the kernel: the tables, rules and routes of `auto_nft` and
//! of the tun inbound, which send traffic to its sockets after they are gone, and the interfaces
//! of a WireGuard endpoint in kernel mode, which go on carrying the tunnel with its key. `run` removes them
//! before it starts when no other process of ours runs in the network namespace, and `ours clean`
//! on request.
//!
//! Each running process holds an abstract Unix socket named after it. The kernel drops it with
//! the process however it ends, SIGKILL included, and lists it in `/proc/net/unix` of its
//! network namespace only, where the tables and rules live too.

use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};

use ours_api::config::Config;

const PREFIX: &str = "ours/run/";

/// This process among the running ones of its network namespace, while held.
pub struct Presence {
    _socket: UnixListener,
}

pub fn announce() -> io::Result<Presence> {
    let address = SocketAddr::from_abstract_name(format!("{PREFIX}{}", std::process::id()))?;
    Ok(Presence {
        _socket: UnixListener::bind_addr(&address)?,
    })
}

/// The other processes of ours running in this network namespace.
pub fn others() -> io::Result<Vec<u32>> {
    let own = std::process::id();
    let table = std::fs::read_to_string("/proc/net/unix")?;
    Ok(table
        .lines()
        .filter_map(|line| {
            line.split_whitespace()
                .nth(7)?
                .strip_prefix('@')?
                .strip_prefix(PREFIX)?
                .parse()
                .ok()
        })
        .filter(|pid| *pid != own)
        .collect())
}

/// Deletes what a process that ran `options` (or the defaults) left. Without `everything`, as a
/// start does: only what this binary's own tables show was left, since the route tables and
/// rule priorities are ones the host or sing-box may use too. With it, on request: whatever the
/// configuration names, and the rules at the tun inbound's priorities.
pub fn clean(options: Option<&Config>, everything: bool) -> Result<(), String> {
    #[cfg(any(feature = "auto-nft", feature = "tun", feature = "wireguard"))]
    let mut errors = Vec::new();
    #[cfg(not(any(feature = "auto-nft", feature = "tun", feature = "wireguard")))]
    let errors: Vec<String> = Vec::new();
    #[cfg(feature = "auto-nft")]
    if let Err(error) = match options {
        Some(options) if !everything => crate::auto_nft::clean_left(options).map(drop),
        _ => crate::auto_nft::clean(options),
    } {
        errors.push(format!("auto_nft: {error}"));
    }
    #[cfg(feature = "tun")]
    if let Err(error) = ours_mod_tun::clean(options, everything) {
        errors.push(format!("tun: {error}"));
    }
    #[cfg(feature = "wireguard")]
    match ours_mod_wireguard::clean() {
        Ok(removed) if !removed.is_empty() => {
            tracing::info!(
                "wireguard: removed the interfaces left: {}",
                removed.join(", ")
            )
        }
        Ok(_) => {}
        Err(error) => errors.push(format!("wireguard: {error}")),
    }
    #[cfg(not(feature = "tun"))]
    let _ = everything;
    #[cfg(not(any(feature = "auto-nft", feature = "tun")))]
    let _ = options;
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// At the start of `run`: announces the process and, when it is the only one in the network
/// namespace, removes what an earlier one left. Errors are only logged: the start goes on.
pub fn at_start(options: &Config) -> Option<Presence> {
    let presence = match announce() {
        Ok(presence) => presence,
        Err(error) => {
            tracing::debug!("announce the process: {error}");
            return None;
        }
    };
    match others() {
        Ok(others) if others.is_empty() => {
            if crate::permissions::may_admin()
                && let Err(error) = clean(Some(options), false)
            {
                tracing::warn!("remove what a stopped process left: {error}");
            }
        }
        Ok(others) => {
            tracing::debug!("ours runs here already ({others:?}): what it holds is left as it is")
        }
        Err(error) => tracing::debug!("list the running processes: {error}"),
    }
    Some(presence)
}

/// `ours clean`: refuses while another process runs here, whose tables these may be.
pub fn command(options: Option<&Config>) -> Result<(), String> {
    let others = others().map_err(|error| format!("list the running processes: {error}"))?;
    if !others.is_empty() {
        let pids: Vec<String> = others.iter().map(u32::to_string).collect();
        return Err(format!(
            "ours is running in this network namespace (pid {}): stop it first",
            pids.join(", ")
        ));
    }
    clean(options, true)
}
