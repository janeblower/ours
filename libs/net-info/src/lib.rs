//! What the host's network looks like from inside the process: the interfaces and which one the
//! default route leaves by, the socket behind a connection, and the neighbours a local network
//! knows.
//!
//! Reading needs no privileges: the tables are dumps over rtnetlink,
//! the socket lookup uses `INET_DIAG` and `/proc`, and a lease file is read as any file is. What
//! cannot be read is reported as an error instead of an empty answer, so a rule whose mechanism
//! is missing fails loudly. [`request`], [`policy`], [`nft`] and [`conntrack`]
//! write, for `auto_nft`, and need `CAP_NET_ADMIN`; so do [`link`] and [`wireguard`], for the
//! interfaces the process creates itself.
//!
//! [`Network`] is the shared table the dialer and the rule conditions both read. It is filled
//! when the instance is built and read again on each use, so a rule that matches on the default
//! interface's type always sees the current one.

pub mod conntrack;
pub mod genl;
pub mod inet_diag;
pub mod lease;
pub mod link;
pub mod netlink;
pub mod nft;
pub mod policy;
pub mod proc;
pub mod request;
pub mod wan;
pub mod wireguard;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

pub use inet_diag::Protocol;
pub use lease::Leases;
pub use netlink::Link;

/// A snapshot of the host's interfaces and default route.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub links: Vec<Link>,
    /// The interface index the default route leaves by, if there is one.
    pub default_index: Option<u32>,
    /// Every address the host has, of every interface; a connection from one of them is local.
    pub addresses: Vec<std::net::IpAddr>,
}

impl Snapshot {
    pub fn read() -> io::Result<Snapshot> {
        let links = netlink::links()?;
        let routes = netlink::routes()?;
        let addresses = netlink::all_addresses()?;
        Ok(Snapshot {
            links,
            default_index: netlink::default_route_interface(&routes),
            addresses,
        })
    }

    /// The default interface's name, if the routing table names one that exists.
    pub fn default_interface(&self) -> Option<&Link> {
        let index = self.default_index?;
        self.links.iter().find(|link| link.index == index)
    }

    /// The interface `name`, by name or by index as `default_interface` may spell one.
    pub fn interface(&self, name: &str) -> Option<&Link> {
        self.links
            .iter()
            .find(|link| link.name == name || Some(link.index) == name.parse().ok())
    }

    /// Every interface that is up, in index order: what a network strategy chooses from.
    pub fn up(&self) -> Vec<&Link> {
        self.links.iter().filter(|link| link.up).collect()
    }
}

/// How long a snapshot is trusted before it is read again. The rule conditions read the snapshot
/// on every connection, and a dump per connection would cost more than the rules save.
pub const REFRESH: Duration = Duration::from_secs(1);

/// The host's network state, shared by the components that read it: the dialer, the rule
/// conditions and the instance.
///
/// The snapshot is taken lazily: the first reader after [`REFRESH`] reads the tables again. A
/// read that fails leaves the previous snapshot in place and is reported to the caller, so a
/// caller that must have an answer (a rule that matches on it) can fail with the reason instead
/// of silently matching nothing.
pub struct Network {
    root: PathBuf,
    sys_class_net: PathBuf,
    state: RwLock<State>,
    processes: Mutex<proc::Cache>,
    /// What each source was last found to be: a rule on MAC or hostname asks for every connection.
    neighbours: Mutex<HashMap<std::net::IpAddr, (Instant, Option<Neighbour>)>>,
}

#[derive(Default)]
struct State {
    snapshot: Option<(Instant, Snapshot)>,
    /// The last failure, so a rule that matched nothing can say why.
    error: Option<String>,
}

impl Network {
    /// Reads the host's tables now and keeps them until [`REFRESH`] passes.
    pub fn new() -> io::Result<Arc<Network>> {
        Network::with_root(proc::proc_root())
    }

    /// The same, reading processes and lease files under `root`, which tests move.
    pub fn with_root(root: PathBuf) -> io::Result<Arc<Network>> {
        let snapshot = Snapshot::read()?;
        Ok(Arc::new(Network {
            root,
            sys_class_net: PathBuf::from("/sys/class/net"),
            state: RwLock::new(State {
                snapshot: Some((Instant::now(), snapshot)),
                error: None,
            }),
            processes: Mutex::new(proc::Cache::default()),
            neighbours: Mutex::default(),
        }))
    }

    /// A network over a snapshot given by hand, for tests and for a build that cannot read the
    /// kernel's tables but is told what they are.
    pub fn from_snapshot(snapshot: Snapshot) -> Arc<Network> {
        Arc::new(Network {
            root: proc::proc_root(),
            sys_class_net: PathBuf::from("/sys/class/net"),
            state: RwLock::new(State {
                snapshot: Some((Instant::now(), snapshot)),
                error: None,
            }),
            processes: Mutex::new(proc::Cache::default()),
            neighbours: Mutex::default(),
        })
    }

    /// The same, describing interfaces from `sys_class_net` and processes from `root`.
    pub fn from_parts(root: PathBuf, sys_class_net: PathBuf, snapshot: Snapshot) -> Arc<Network> {
        Arc::new(Network {
            root,
            sys_class_net,
            state: RwLock::new(State {
                snapshot: Some((Instant::now(), snapshot)),
                error: None,
            }),
            processes: Mutex::new(proc::Cache::default()),
            neighbours: Mutex::default(),
        })
    }

    /// A network that reads nothing until asked, for a build whose configuration uses none of it.
    pub fn empty() -> Arc<Network> {
        Arc::new(Network {
            root: proc::proc_root(),
            sys_class_net: PathBuf::from("/sys/class/net"),
            state: RwLock::new(State::default()),
            processes: Mutex::new(proc::Cache::default()),
            neighbours: Mutex::default(),
        })
    }

    /// The current snapshot, read again when it is older than [`REFRESH`].
    pub fn snapshot(&self) -> Result<Snapshot, String> {
        let fresh = {
            let state = read(&self.state);
            state
                .snapshot
                .as_ref()
                .filter(|(at, _)| at.elapsed() < REFRESH)
                .map(|(_, snapshot)| snapshot.clone())
        };
        if let Some(snapshot) = fresh {
            return Ok(snapshot);
        }
        match Snapshot::read() {
            Ok(snapshot) => {
                let mut state = write(&self.state);
                state.snapshot = Some((Instant::now(), snapshot.clone()));
                state.error = None;
                Ok(snapshot)
            }
            Err(error) => {
                let mut state = write(&self.state);
                // An older snapshot is better than none: a routing table that stayed the same
                // through a transient read failure is still the one traffic takes.
                state.error = Some(error.to_string());
                state
                    .snapshot
                    .as_ref()
                    .map(|(_, snapshot)| snapshot.clone())
                    .ok_or(error.to_string())
            }
        }
    }

    /// The current snapshot's default interface, or the reason there is none.
    pub fn default_interface(&self) -> Result<Option<Link>, String> {
        Ok(self.snapshot()?.default_interface().cloned())
    }

    /// The kind of the default interface, which a rule's `network_type` and the dialer's
    /// strategy classify.
    pub fn default_interface_kind(&self) -> Result<Option<InterfaceKind>, String> {
        let snapshot = self.snapshot()?;
        Ok(snapshot
            .default_interface()
            .map(|link| interface_type(&link.name, &self.sys_class_net(&link.name))))
    }

    /// What kind of interface `name` is, if the host has it.
    pub fn interface_kind(&self, name: &str) -> Result<Option<InterfaceKind>, String> {
        let snapshot = self.snapshot()?;
        Ok(snapshot
            .interface(name)
            .map(|link| interface_type(&link.name, &self.sys_class_net(&link.name))))
    }

    /// The addresses configured on an interface, as the kernel's address table describes them.
    pub fn interface_addresses(&self, name: &str) -> Result<Vec<std::net::IpAddr>, String> {
        netlink::addresses_of(name).map_err(|error| format!("read addresses of {name}: {error}"))
    }

    /// The executable, user and uid of the process behind a flow; `Ok(None)` when no process
    /// holds it, which is how a connection from outside the host answers.
    pub fn process(
        &self,
        protocol: Protocol,
        source: SocketAddr,
        destination: Option<SocketAddr>,
    ) -> io::Result<Option<proc::Process>> {
        let query = inet_diag::query_of(protocol, source, destination).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("no address family for {source}"),
            )
        })?;
        let connection = inet_diag::Connection::open()?;
        let Some(socket) = connection.find(query)? else {
            return Ok(None);
        };
        lock(&self.processes).process(&self.root, socket.inode, socket.uid)
    }

    /// What a local address is known by: the neighbour table first, then the lease files, then
    /// the MAC an IPv6 address embeds.
    pub fn neighbour(
        &self,
        address: std::net::IpAddr,
        configured: &[String],
    ) -> io::Result<Option<Neighbour>> {
        let now = Instant::now();
        if let Some((read, found)) = lock(&self.neighbours).get(&address)
            && now.duration_since(*read) < REFRESH
        {
            return Ok(found.clone());
        }
        let found = self.read_neighbour(address, configured)?;
        let mut cached = lock(&self.neighbours);
        if cached.len() >= 4096 {
            cached.retain(|_, (read, _)| now.duration_since(*read) < REFRESH);
        }
        cached.insert(address, (now, found.clone()));
        Ok(found)
    }

    fn read_neighbour(
        &self,
        address: std::net::IpAddr,
        configured: &[String],
    ) -> io::Result<Option<Neighbour>> {
        let neighbours = netlink::neighbours()?;
        let mut mac = neighbours
            .iter()
            .find(|neighbour| neighbour.address == address)
            .and_then(|neighbour| neighbour.mac);
        if mac.is_none()
            && let std::net::IpAddr::V6(address) = address
        {
            mac = lease::mac_from_eui64(address);
        }
        let leases = self.leases(configured);
        if mac.is_none() {
            mac = leases.mac(address);
        }
        let hostname = leases.hostname(address).map(ToString::to_string);
        if mac.is_none() && hostname.is_none() {
            return Ok(None);
        }
        Ok(Some(Neighbour {
            address,
            mac,
            hostname,
        }))
    }

    /// The leases this build reads: the configured files if any, else those of
    /// [`DEFAULT_LEASE_FILES`] that hold something.
    pub fn leases(&self, configured: &[String]) -> Leases {
        let mut leases = Leases::default();
        let paths: Vec<std::path::PathBuf> = if configured.is_empty() {
            lease_paths()
        } else {
            configured.iter().map(std::path::PathBuf::from).collect()
        };
        for path in paths {
            leases.load(&path);
        }
        leases
    }

    /// The addresses `hostname` answers at, as sing-box's neighbour resolver gives them to
    /// `neighbor_domain`: its leases, then every address the leases or the neighbour table tie
    /// to one of its MACs. Link-local IPv6 is left out, as an AAAA record cannot carry its zone.
    pub fn addresses_of(&self, hostname: &str, configured: &[String]) -> Vec<std::net::IpAddr> {
        let leases = self.leases(configured);
        let mut addresses = leases.addresses(hostname);
        let macs = leases.macs(hostname);
        if !macs.is_empty() {
            for neighbour in netlink::neighbours().unwrap_or_default() {
                if neighbour.mac.is_some_and(|mac| macs.contains(&mac))
                    && !addresses.contains(&neighbour.address)
                {
                    addresses.push(neighbour.address);
                }
            }
        }
        addresses.retain(
            |address| !matches!(address, std::net::IpAddr::V6(v6) if v6.is_unicast_link_local()),
        );
        addresses
    }

    /// Where the kernel describes the interface named `name`.
    fn sys_class_net(&self, name: &str) -> PathBuf {
        self.sys_class_net.join(name)
    }
}

/// The lease files sing-box reads when the configuration names none: those that exist and hold
/// something.
pub const DEFAULT_LEASE_FILES: &[&str] = &[
    "/tmp/dhcp.leases",
    "/var/lib/dhcp/dhcpd.leases",
    "/var/lib/dhcpd/dhcpd.leases",
    "/var/lib/kea/kea-leases4.csv",
    "/var/lib/kea/kea-leases6.csv",
];

fn lease_paths() -> Vec<PathBuf> {
    DEFAULT_LEASE_FILES
        .iter()
        .map(PathBuf::from)
        .filter(|path| std::fs::metadata(path).is_ok_and(|metadata| metadata.len() > 0))
        .collect()
}

/// What kind of interface `name` is, by what the kernel calls it and what `/sys/class/net` says
/// it runs on. sing-box takes the type from the platform; on Linux it is this classification,
/// which is all a strategy needs and all a rule can be built on without a platform layer.
pub fn interface_type(name: &str, sys_class_net: &std::path::Path) -> InterfaceKind {
    if std::fs::metadata(sys_class_net.join("wireless")).is_ok()
        || std::fs::metadata(sys_class_net.join("phy80211")).is_ok()
    {
        return InterfaceKind::Wifi;
    }
    // `wwan` is what the kernel exposes for a mobile broadband device; a modem's `ppp` and
    // `rmnet` interfaces are named that way on the platforms this runs on.
    if std::fs::metadata(sys_class_net.join("wwan")).is_ok()
        || ["wwan", "ppp", "rmnet", "cdc-wdm"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
    {
        return InterfaceKind::Cellular;
    }
    if name == "lo" {
        return InterfaceKind::Other;
    }
    // Every other interface on a host carries a link, virtual or not.
    InterfaceKind::Ethernet
}

/// What an interface runs on, as `network_type` and a network strategy name it.
///
/// `Other` covers what is none of the first three, loopback included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterfaceKind {
    Wifi,
    Cellular,
    Ethernet,
    Other,
}

/// A local address as the neighbour tables know it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbour {
    pub address: std::net::IpAddr,
    pub mac: Option<[u8; 6]>,
    pub hostname: Option<String>,
}

/// A socket's owner, as the rules read it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Owner {
    pub uid: Option<u32>,
    pub user: Option<String>,
    pub paths: Vec<String>,
}

/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Read-locks `lock`, taking the data of a holder that panicked: nothing here leaves it torn.
fn read<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Write-locks `lock`, taking the data of a holder that panicked: nothing here leaves it torn.
fn write<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interface_type_follows_the_kernel_s_classification() {
        let base = std::env::temp_dir().join(format!("ours-net-info-class-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let wireless = base.join("net-wireless");
        let wwan = base.join("net-wwan");
        std::fs::create_dir_all(wireless.join("wireless")).unwrap();
        std::fs::create_dir_all(wwan.join("wwan")).unwrap();
        assert_eq!(interface_type("wlan0", &wireless), InterfaceKind::Wifi);
        assert_eq!(interface_type("wwan0", &wwan), InterfaceKind::Cellular);
        assert_eq!(
            interface_type("eth0", &base.join("missing")),
            InterfaceKind::Ethernet
        );
        assert_eq!(
            interface_type("lo", &base.join("missing")),
            InterfaceKind::Other
        );
        assert_eq!(
            interface_type("ppp0", &base.join("missing")),
            InterfaceKind::Cellular
        );
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_snapshot_finds_its_interface_by_name_and_by_index() {
        let snapshot = Snapshot {
            links: vec![
                Link {
                    index: 2,
                    name: "eth0".into(),
                    up: true,
                },
                Link {
                    index: 3,
                    name: "lo".into(),
                    up: true,
                },
            ],
            default_index: Some(2),
            addresses: Vec::new(),
        };
        assert_eq!(
            snapshot.default_interface().map(|link| link.name.as_str()),
            Some("eth0")
        );
        assert_eq!(snapshot.interface("eth0").map(|link| link.index), Some(2));
        assert_eq!(
            snapshot.interface("2").map(|link| link.name.as_str()),
            Some("eth0")
        );
        assert_eq!(snapshot.interface("wlan0"), None);
        assert_eq!(snapshot.up().len(), 2);
    }

    #[test]
    fn a_snapshot_without_a_default_route_names_no_interface() {
        let snapshot = Snapshot {
            links: vec![Link {
                index: 2,
                name: "eth0".into(),
                up: true,
            }],
            default_index: None,
            addresses: Vec::new(),
        };
        assert_eq!(snapshot.default_interface(), None);
    }
}
