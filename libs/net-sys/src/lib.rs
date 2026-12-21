//! Linux sockets beyond what tokio opens by itself.
//!
//! Every socket here is set up through socket2 and rustix, which keep the system calls behind safe
//! interfaces, and `ours-sys` for the few they lack, and then handed to tokio.

// Every layer above reaches the kernel through this crate, so this is where another target stops.
#[cfg(not(target_os = "linux"))]
compile_error!(
    "ours supports Linux only: its sockets, splice, kernel TLS, netlink and TPROXY are Linux interfaces; build for a *-linux-gnu or *-linux-musl target"
);

pub mod batch;
mod cmsg;
pub mod netns;
pub mod retry;
pub mod splice;
pub mod stream;
pub mod tproxy;
pub mod udp;
pub mod watch;
pub mod zerocopy;

/// The source of a write that reads straight into the writer's buffer, so that the writer needs
/// a buffer only once there is data.
pub trait ReadInto {
    /// Ready once a read may find data, or the end of the source.
    fn poll_read_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>>;

    /// Reads into `bufs` in order, as `readv` does; `WouldBlock` when there was nothing after
    /// all, and readiness is to be awaited again.
    fn read_into(&mut self, bufs: &mut [io::IoSliceMut<'_>]) -> io::Result<usize>;
}

impl ReadInto for TcpStream {
    fn poll_read_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        TcpStream::poll_read_ready(self, cx)
    }

    fn read_into(&mut self, bufs: &mut [io::IoSliceMut<'_>]) -> io::Result<usize> {
        self.try_io(tokio::io::Interest::READABLE, || {
            rustix::io::readv(&*self, bufs).map_err(io::Error::from)
        })
    }
}

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

/// As sing-box's `constant.TCPKeepAliveInitial`.
const TCP_KEEP_ALIVE_IDLE: Duration = Duration::from_secs(5 * 60);
/// As sing-box's `constant.TCPKeepAliveInterval`.
const TCP_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(75);
/// The queue of half-open connections a listening socket may carry over TFO, the same backlog
/// `listen` is given.
const TCP_FASTOPEN_QUEUE: i32 = 1024;

/// An `int` socket option, which is what most of them take.
pub(crate) fn set_int(socket: impl AsFd, level: i32, name: i32, value: i32) -> io::Result<()> {
    ours_sys::setsockopt(socket, level, name, &value.to_ne_bytes())
}

fn int(socket: impl AsFd, level: i32, name: i32) -> io::Result<i32> {
    let mut value = [0; 4];
    ours_sys::getsockopt(socket, level, name, &mut value)?;
    Ok(i32::from_ne_bytes(value))
}

/// Which side of a TCP connection a socket will take, as the options differ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpRole {
    /// `TCP_FASTOPEN_CONNECT`: send data in the handshake's first packet.
    Connect,
    /// `TCP_FASTOPEN`: accept connections that already carry data.
    Listen,
}

/// The address family a socket is opened in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    /// The family of `addr`, mapped IPv6 addresses included.
    pub fn of(addr: SocketAddr) -> Family {
        if addr.is_ipv4() || addr.ip().to_canonical().is_ipv4() {
            Family::V4
        } else {
            Family::V6
        }
    }
}

/// The mark every socket of an instance carries besides its own, so that `auto_nft`'s output
/// chain lets the proxy's own traffic by; zero when it does not run. Clones share it, so the
/// sockets of components built before a change carry the new mark from then on.
#[derive(Clone, Default)]
pub struct OwnMark(std::sync::Arc<std::sync::atomic::AtomicU32>);

impl OwnMark {
    pub fn get(&self) -> u32 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set(&self, mark: u32) {
        self.0.store(mark, std::sync::atomic::Ordering::Relaxed);
    }
}

impl std::fmt::Debug for OwnMark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OwnMark({:#x})", self.get())
    }
}

/// The same mark of the same instance: what it is now does not tell options apart.
impl PartialEq for OwnMark {
    fn eq(&self, other: &OwnMark) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for OwnMark {}

/// Options a socket takes before it binds or connects.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SocketOptions {
    /// Allow IP fragmentation for UDP (`IP[V6]_MTU_DISCOVER=DONT`); otherwise DO.
    pub udp_fragment: bool,
    /// `SO_BINDTODEVICE`.
    pub bind_interface: Option<String>,
    /// `SO_MARK`; zero leaves it unset.
    pub routing_mark: u32,
    /// Added to `routing_mark`: the instance's own mark.
    pub own_mark: OwnMark,
    pub reuse_addr: bool,
    /// `SO_REUSEPORT`: one listening socket per CPU on the same address.
    pub reuse_port: bool,
    /// `TCP_KEEPIDLE`; none takes sing-box's five minutes.
    pub tcp_keep_alive: Option<Duration>,
    /// `TCP_KEEPINTVL`; none takes sing-box's 75 seconds.
    pub tcp_keep_alive_interval: Option<Duration>,
    /// `SO_KEEPALIVE` off: takes precedence over the two above.
    pub disable_keep_alive: bool,
    /// `TCP_FASTOPEN` when listening, `TCP_FASTOPEN_CONNECT` when connecting.
    pub tcp_fast_open: bool,
    /// Opens the socket with `IPPROTO_MPTCP` rather than `IPPROTO_TCP`.
    pub tcp_multi_path: bool,
    /// `TCP_CONGESTION`: the congestion control algorithm, such as `bbr`; none keeps the
    /// system's default.
    pub tcp_congestion: Option<String>,
    /// `inet4_bind_address`: the local address an IPv4 socket binds to before it connects.
    pub inet4_bind_address: Option<std::net::Ipv4Addr>,
    /// `inet6_bind_address`: the same for an IPv6 socket.
    pub inet6_bind_address: Option<std::net::Ipv6Addr>,
    /// `bind_address_no_port`: the kernel leaves the source port to connect time, so sockets
    /// share one port while their 4-tuples differ.
    pub bind_address_no_port: bool,
    /// The network namespace a listening socket is opened in: the accepted connections and the
    /// packets it answers stay there. Dialers take their namespace separately.
    pub netns: Option<std::path::PathBuf>,
    /// Not of the socket but of the connections it accepts: how long one has from being
    /// accepted to its first request; none takes the listening layer's default.
    pub handshake_timeout: Option<Duration>,
    /// How many accepted connections may be short of their first request at once; past it the
    /// listener stops accepting until one gets there or ends. None for no limit.
    pub max_handshakes: Option<usize>,
}

impl SocketOptions {
    /// The family the bind addresses name, if any; both naming different ones is a configuration
    /// mistake the config layer already refuses.
    pub fn family(&self) -> Option<Family> {
        match (
            self.inet4_bind_address.is_some(),
            self.inet6_bind_address.is_some(),
        ) {
            (true, false) => Some(Family::V4),
            (false, true) => Some(Family::V6),
            _ => None,
        }
    }

    /// The local address a socket of `addr`'s family binds to, if the options name one.
    pub fn local_address(&self, addr: SocketAddr) -> Option<SocketAddr> {
        if addr.is_ipv4() {
            self.inet4_bind_address
                .map(|ip| SocketAddr::new(ip.into(), 0))
        } else {
            self.inet6_bind_address
                .map(|ip| SocketAddr::new(ip.into(), 0))
        }
    }

    /// Applies only to UDP sockets. IPv6 sockets also carry IPv4 on dual-stack listeners.
    pub fn apply_udp(&self, socket: &Socket) -> io::Result<()> {
        use rustix::net::sockopt::{Ipv4PathMtuDiscovery as V4, Ipv6PathMtuDiscovery as V6};
        rustix::net::sockopt::set_ip_mtu_discover(
            socket,
            if self.udp_fragment { V4::DONT } else { V4::DO },
        )?;
        if socket.domain()? == Domain::IPV6 {
            rustix::net::sockopt::set_ipv6_mtu_discover(
                socket,
                if self.udp_fragment { V6::DONT } else { V6::DO },
            )?;
        }
        Ok(())
    }

    fn apply(&self, socket: &Socket, role: Option<TcpRole>) -> io::Result<()> {
        if let Some(interface) = &self.bind_interface {
            bind_device(socket, interface)?;
        }
        set_mark(socket, self.routing_mark | self.own_mark.get())?;
        if self.bind_address_no_port && role == Some(TcpRole::Connect) {
            // `IP_BIND_ADDRESS_NO_PORT`, as sing-box sets it: only for TCP, and a kernel without
            // it is not a failure, since the option only saves the port for connect time.
            match set_int(socket, libc::IPPROTO_IP, libc::IP_BIND_ADDRESS_NO_PORT, 1) {
                Err(error)
                    if matches!(error.raw_os_error(), Some(libc::ENOPROTOOPT | libc::EINVAL)) => {}
                result => result?,
            }
        }
        if self.reuse_addr {
            socket.set_reuse_address(true)?;
        }
        if self.reuse_port {
            socket.set_reuse_port(true)?;
        }
        if let Some(role) = role {
            self.apply_keep_alive(socket)?;
            self.apply_congestion(socket)?;
            // The two sides name the same feature, but only the listener takes a backlog.
            if self.tcp_fast_open {
                match role {
                    TcpRole::Listen => set_int(
                        socket,
                        libc::IPPROTO_TCP,
                        libc::TCP_FASTOPEN,
                        TCP_FASTOPEN_QUEUE,
                    )?,
                    TcpRole::Connect => {
                        set_int(socket, libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT, 1)?
                    }
                }
            }
        }
        Ok(())
    }

    fn apply_keep_alive(&self, socket: &Socket) -> io::Result<()> {
        if self.disable_keep_alive {
            return socket.set_keepalive(false);
        }
        let keepalive = TcpKeepalive::new()
            .with_time(self.tcp_keep_alive.unwrap_or(TCP_KEEP_ALIVE_IDLE))
            .with_interval(
                self.tcp_keep_alive_interval
                    .unwrap_or(TCP_KEEP_ALIVE_INTERVAL),
            );
        socket.set_tcp_keepalive(&keepalive)
    }

    fn apply_congestion(&self, socket: &Socket) -> io::Result<()> {
        let Some(name) = &self.tcp_congestion else {
            return Ok(());
        };
        rustix::net::sockopt::set_tcp_congestion(socket, name).map_err(|error| match error {
            rustix::io::Errno::NOENT => io::Error::new(io::ErrorKind::Unsupported, congestion_unavailable(name, &available_congestion())),
            rustix::io::Errno::PERM => io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("tcp_congestion: `{name}` is not in net.ipv4.tcp_allowed_congestion_control and the process lacks CAP_NET_ADMIN"),
            ),
            error => error.into(),
        })
    }
}

const AVAILABLE_CONGESTION: &str = "/proc/sys/net/ipv4/tcp_available_congestion_control";

fn available_congestion() -> String {
    std::fs::read_to_string(AVAILABLE_CONGESTION).unwrap_or_default()
}

fn congestion_unavailable(name: &str, available: &str) -> String {
    format!(
        "tcp_congestion: `{name}` is not available in this kernel (available: {}); load it with `modprobe tcp_{name}`",
        available.trim()
    )
}

/// Refuses a congestion control algorithm the kernel does not offer, so a configuration naming
/// one fails while it is built rather than on its first connection. A system whose list cannot
/// be read is left to the socket option to judge.
pub fn check_tcp_congestion(name: &str) -> Result<(), String> {
    match std::fs::read_to_string(AVAILABLE_CONGESTION) {
        Ok(available) => congestion_listed(name, &available),
        Err(_) => Ok(()),
    }
}

fn congestion_listed(name: &str, available: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("tcp_congestion: empty algorithm name".to_string());
    }
    if available.split_whitespace().any(|listed| listed == name) {
        Ok(())
    } else {
        Err(congestion_unavailable(name, available))
    }
}

/// Asks for a receive buffer of `bytes`, past `net.core.rmem_max` where the process may;
/// otherwise as much of it as that limit allows.
pub fn widen_receive_buffer<F: AsFd>(socket: &F, bytes: usize) {
    if rustix::net::sockopt::set_socket_recv_buffer_size_force(socket, bytes).is_err() {
        let _ = rustix::net::sockopt::set_socket_recv_buffer_size(socket, bytes);
    }
}

/// Keepalive and congestion control for a connection accepted on a socket that was handed over:
/// the flags belong to the socket both inbounds share, so each side sets on the connections it
/// accepts what it wants, while the listening socket keeps what its first owner set.
pub fn apply_accepted<F: AsFd>(socket: &F, options: &SocketOptions) -> io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    options.apply_keep_alive(&socket)?;
    options.apply_congestion(&socket)
}

/// MPTCP is a protocol a socket is opened with, so a kernel without it refuses the socket itself,
/// and a kernel with the feature switched off refuses with `EPERM`. Both are reported as an
/// unavailable option rather than as an unhelpful errno.
fn mptcp_unavailable(error: io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(libc::EPROTONOSUPPORT | libc::EOPNOTSUPP | libc::ENOPROTOOPT | libc::EPERM) => {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "tcp_multi_path: MPTCP is not supported by this kernel or is disabled by net.mptcp.enabled",
            )
        }
        _ => error,
    }
}

fn tcp_protocol(options: &SocketOptions) -> Protocol {
    if options.tcp_multi_path {
        Protocol::MPTCP
    } else {
        Protocol::TCP
    }
}

/// The CPUs this process may run on.
pub fn allowed_cpus() -> io::Result<Vec<usize>> {
    let set = rustix::thread::sched_getaffinity(None)?;
    Ok((0..rustix::thread::CpuSet::MAX_CPU)
        .filter(|&cpu| set.is_set(cpu))
        .collect())
}

/// Takes a listening socket over from the inbound it replaces without closing it: the duplicate
/// shares the socket itself, its accept queue and its flags, and readiness wakes both owners
/// until the old one has let go.
pub fn inherited_tcp_listener(fd: &OwnedFd) -> io::Result<tokio::net::TcpListener> {
    let socket = Socket::from(std::net::TcpListener::from(fd.try_clone()?));
    socket.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(socket.into())
}

/// The same for the socket an inbound receives packets on.
pub fn inherited_udp_socket(fd: &OwnedFd) -> io::Result<UdpSocket> {
    let socket = Socket::from(std::net::UdpSocket::from(fd.try_clone()?));
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

/// The port a socket kept for a handover is bound to.
pub fn bound_port(fd: &OwnedFd) -> Option<u16> {
    socket2::SockRef::from(fd)
        .local_addr()
        .ok()?
        .as_socket()
        .map(|addr| addr.port())
}

/// Fails with `AddrInUse` when another socket already holds `addr` for TCP (or UDP). The shards
/// of a listener share its address with `SO_REUSEPORT`, which lets them share it with anything
/// else that set it as well — another instance, another inbound — and a UDP listener takes
/// `SO_REUSEADDR`, which does the same: a bind without them finds the holder. Any other failure
/// is left for the listener's own bind to report.
pub fn check_free(addr: SocketAddr, tcp: bool, options: &SocketOptions) -> io::Result<()> {
    let probe = listening(options, move |options| {
        let socket = if tcp {
            Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
        } else {
            Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))
        }?;
        if let Some(interface) = &options.bind_interface {
            bind_device(&socket, interface)?;
        }
        // As the listener does: a TCP port whose connections linger in TIME_WAIT is free.
        socket.set_reuse_address(tcp)?;
        if addr.is_ipv6() {
            socket.set_only_v6(false)?;
        }
        socket.bind(&addr.into())
    });
    match probe {
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
            let network = if tcp { "tcp" } else { "udp" };
            Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "listen {addr} ({network}): address already in use by another process or inbound"
                ),
            ))
        }
        _ => Ok(()),
    }
}

fn owned_fd<F: AsFd>(socket: &F) -> io::Result<OwnedFd> {
    socket.as_fd().try_clone_to_owned()
}

/// Raises the soft limit on open descriptors to the hard one, as the Go runtime does: a proxy
/// holds several per connection, and the usual soft 1024 runs out at a few hundred of them.
/// Returns the soft limit before and after; `None` when it is unknown or could not change.
pub fn raise_descriptor_limit() -> Option<(u64, u64)> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let limit = getrlimit(Resource::Nofile);
    let (Some(soft), Some(hard)) = (limit.current, limit.maximum) else {
        return None;
    };
    if soft >= hard {
        return Some((soft, soft));
    }
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(hard),
            maximum: Some(hard),
        },
    )
    .ok()?;
    Some((soft, hard))
}

/// Grows the descriptor table to hold at least `count` descriptors.
///
/// Growing the table of a multi-threaded process waits for an RCU grace period, tens of
/// milliseconds on a busy many-CPU host, so call this while the process is single-threaded.
/// Best effort: a limit below `count` leaves the table as it was.
pub fn reserve_descriptors(count: usize) {
    let Ok(highest) = i32::try_from(count.saturating_sub(1)) else {
        return;
    };
    if let Ok(fd) = rustix::io::fcntl_dupfd_cloexec(std::io::stderr(), highest) {
        drop(fd);
    }
}

/// Keeps transparent huge pages out of this process.
///
/// With THP `always`, touching any 2 MiB-aligned span of a thread stack or of a large, mostly
/// unused buffer backs all of it: an idle shard's stack alone then takes 2 MiB. The proxy's
/// memory is many small buffers that gain nothing from huge pages. Best effort.
pub fn disable_huge_pages() {
    let _ = rustix::thread::disable_transparent_huge_pages(true);
}

/// The kernel's id of the calling thread, which the calls below take to act on it from another.
pub fn current_thread_id() -> i32 {
    rustix::thread::gettid().as_raw_nonzero().get()
}

/// Lets the thread `id` (the calling one when `None`) run only on `cpus`.
pub fn set_thread_affinity(id: Option<i32>, cpus: &[usize]) -> io::Result<()> {
    let mut set = rustix::thread::CpuSet::new();
    for &cpu in cpus {
        set.set(cpu);
    }
    let pid = id.and_then(rustix::thread::Pid::from_raw);
    Ok(rustix::thread::sched_setaffinity(pid, &set)?)
}

/// The CPU time the thread `id` of this process has used.
pub fn thread_cpu_time(id: i32) -> io::Result<std::time::Duration> {
    ours_sys::thread_cpu_time(id)
}

fn new_socket(
    addr: SocketAddr,
    kind: Type,
    protocol: Protocol,
    options: &SocketOptions,
    role: Option<TcpRole>,
) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
    socket.set_cloexec(true)?;
    socket.set_nonblocking(true)?;
    options.apply(&socket, role)?;
    if kind == Type::DGRAM {
        options.apply_udp(&socket)?;
    }
    Ok(socket)
}

fn new_tcp_socket(addr: SocketAddr, options: &SocketOptions, role: TcpRole) -> io::Result<Socket> {
    new_socket(
        addr,
        Type::STREAM,
        tcp_protocol(options),
        options,
        Some(role),
    )
    .map_err(|error| {
        if options.tcp_multi_path {
            mptcp_unavailable(error)
        } else {
            error
        }
    })
}

/// Connects to `addr` with Nagle's algorithm off, as Go does for every TCP connection.
pub async fn connect_tcp(addr: SocketAddr, options: &SocketOptions) -> io::Result<TcpStream> {
    connect_tcp_in(addr, options, None).await
}

fn connect_tcp_socket(
    addr: SocketAddr,
    options: &SocketOptions,
) -> io::Result<std::net::TcpStream> {
    let socket = new_tcp_socket(addr, options, TcpRole::Connect)?;
    if let Some(local) = options.local_address(addr) {
        socket.bind(&local.into())?;
    }
    Ok(socket.into())
}

/// The same, opening the socket in `netns` when one is given: a socket keeps the namespace it was
/// made in, so the thread that enters the namespace makes it and the connect goes on as usual.
/// The socket is adopted by tokio only here, in the runtime's own context.
pub async fn connect_tcp_in(
    addr: SocketAddr,
    options: &SocketOptions,
    netns: Option<&std::path::Path>,
) -> io::Result<TcpStream> {
    let socket = match netns {
        Some(path) => {
            let (options, path) = (options.clone(), path.to_path_buf());
            netns::call_async(path, move || connect_tcp_socket(addr, &options)).await?
        }
        None => connect_tcp_socket(addr, options)?,
    };
    let stream = TcpSocket::from_std_stream(socket).connect(addr).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// The first port Linux allows an unprivileged process to bind in this network namespace.
pub fn unprivileged_port_start() -> Option<u16> {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Names what `EPERM` or `EACCES` from `doing` most likely lacks; other errors pass unchanged.
pub fn needs(error: io::Error, doing: impl std::fmt::Display, requirement: &str) -> io::Error {
    if error.kind() != io::ErrorKind::PermissionDenied {
        return error;
    }
    io::Error::new(error.kind(), format!("{doing}: {error}; {requirement}"))
}

fn bind_listener(socket: &Socket, addr: SocketAddr) -> io::Result<()> {
    socket.bind(&addr.into()).map_err(|error| {
        if addr.port() != 0 && unprivileged_port_start().is_some_and(|first| addr.port() < first) {
            return needs(
                error,
                format_args!("bind {addr}"),
                "this port requires CAP_NET_BIND_SERVICE",
            );
        }
        error
    })
}

fn bind_device(socket: &Socket, interface: &str) -> io::Result<()> {
    // Linux before 5.7 allows SO_BINDTODEVICE only with CAP_NET_RAW.
    socket
        .bind_device(Some(interface.as_bytes()))
        .map_err(|error| {
            needs(
                error,
                format_args!("bind to interface {interface}"),
                "requires CAP_NET_RAW",
            )
        })
}

fn set_mark(socket: &Socket, mark: u32) -> io::Result<()> {
    if mark == 0 {
        return Ok(());
    }
    socket.set_mark(mark).map_err(|error| {
        needs(
            error,
            format_args!("set fwmark {mark}"),
            "requires CAP_NET_ADMIN or CAP_NET_RAW",
        )
    })
}

/// A listening TCP socket; one on `::` takes IPv4 connections as well.
pub fn tcp_listener(
    addr: SocketAddr,
    options: &SocketOptions,
) -> io::Result<tokio::net::TcpListener> {
    tcp_listener_handed(addr, options).map(|(listener, _)| listener)
}

/// A listening TCP socket the caller gives the handle of, so a reload can start a successor on
/// it before this one lets go.
pub fn tcp_listener_handed(
    addr: SocketAddr,
    options: &SocketOptions,
) -> io::Result<(tokio::net::TcpListener, OwnedFd)> {
    let socket = listening(options, move |options| {
        let socket = new_tcp_socket(addr, options, TcpRole::Listen)?;
        if addr.is_ipv6() && addr.ip().is_unspecified() {
            socket.set_only_v6(false)?;
        }
        socket.set_reuse_address(true)?;
        bind_listener(&socket, addr)?;
        socket.listen(1024)?;
        Ok(socket)
    })?;
    let handle = owned_fd(&socket)?;
    Ok((tokio::net::TcpListener::from_std(socket.into())?, handle))
}

/// Opens a listening socket with `make`, in `options.netns` when it names one. The socket is
/// adopted by tokio only by the caller, in the runtime's own context.
pub fn listening<T: Send + 'static>(
    options: &SocketOptions,
    make: impl FnOnce(&SocketOptions) -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    match &options.netns {
        None => make(options),
        Some(path) => {
            let options = options.clone();
            netns::call(path, move || make(&options))
        }
    }
}

/// A listening UDP socket and the handle a reload needs to start a successor on it.
pub fn udp_listener_handed(
    addr: SocketAddr,
    options: &SocketOptions,
) -> io::Result<(UdpSocket, OwnedFd)> {
    // `bind_udp_in` makes an ephemeral port on purpose; an inbound needs its own address, so the
    // socket is opened here with the options that matter for listening.
    let socket = listening(options, move |options| {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_cloexec(true)?;
        socket.set_nonblocking(true)?;
        if let Some(interface) = &options.bind_interface {
            bind_device(&socket, interface)?;
        }
        set_mark(&socket, options.routing_mark | options.own_mark.get())?;
        socket.set_reuse_address(true)?;
        if options.reuse_port {
            socket.set_reuse_port(true)?;
        }
        if addr.is_ipv6() {
            socket.set_only_v6(false)?;
        }
        options.apply_udp(&socket)?;
        bind_listener(&socket, addr)?;
        Ok(socket)
    })?;
    let fd = owned_fd(&socket)?;
    Ok((UdpSocket::from_std(socket.into())?, fd))
}

/// The same, opening the socket in `netns` when one is given, and in the family of `destination`
/// when one is: a socket bound to an IPv4 address cannot carry IPv6 packets, and the other way
/// round, so a bind address only applies to the family it names and the other family binds its
/// own unspecified address, as sing-box's `udpDialer4`/`udpDialer6` pair does.
pub fn bind_udp_in(
    options: &SocketOptions,
    netns: Option<&std::path::Path>,
    destination: Option<Family>,
) -> io::Result<(UdpSocket, bool)> {
    let socket = match netns {
        Some(path) => {
            let (options, path) = (options.clone(), path.to_path_buf());
            let socket = netns::call(&path, move || bind_udp_socket(&options, destination))?;
            adopt_udp(socket)?
        }
        None => adopt_udp(bind_udp_socket(options, destination)?)?,
    };
    Ok(socket)
}

/// The same, awaited for a dial in a namespace: the socket is made on a blocking thread and
/// adopted by tokio in the caller's context.
pub async fn bind_udp_in_async(
    options: &SocketOptions,
    netns: Option<&std::path::Path>,
    destination: Option<Family>,
) -> io::Result<(UdpSocket, bool)> {
    let socket = match netns {
        Some(path) => {
            let (options, path) = (options.clone(), path.to_path_buf());
            netns::call_async(path, move || bind_udp_socket(&options, destination)).await?
        }
        None => bind_udp_socket(options, destination)?,
    };
    adopt_udp(socket)
}

fn adopt_udp((socket, dual): (Socket, bool)) -> io::Result<(UdpSocket, bool)> {
    Ok((UdpSocket::from_std(socket.into())?, dual))
}

/// A UDP socket made outside any runtime, bound to the family `destination` goes to when one is
/// given.
fn bind_udp_socket(
    options: &SocketOptions,
    destination: Option<Family>,
) -> io::Result<(Socket, bool)> {
    let bound = |ip: std::net::IpAddr| -> io::Result<Socket> {
        let addr = SocketAddr::new(ip, 0);
        let socket = new_socket(addr, Type::DGRAM, Protocol::UDP, options, None)?;
        socket.bind(&addr.into())?;
        Ok(socket)
    };
    let family = destination.or_else(|| options.family());
    match family {
        Some(Family::V4) => {
            let ip = options.inet4_bind_address.map_or(
                std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                std::net::IpAddr::V4,
            );
            return Ok((bound(ip)?, false));
        }
        Some(Family::V6) => {
            let ip = options.inet6_bind_address.map_or(
                std::net::IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                std::net::IpAddr::V6,
            );
            return Ok((bound(ip)?, false));
        }
        None => {}
    }
    let any6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
    let dual = new_socket(any6, Type::DGRAM, Protocol::UDP, options, None).and_then(|socket| {
        socket.set_only_v6(false)?;
        socket.bind(&any6.into())?;
        Ok(socket)
    });
    match dual {
        Ok(socket) => Ok((socket, true)),
        Err(_) => {
            let any4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
            let socket = new_socket(any4, Type::DGRAM, Protocol::UDP, options, None)?;
            socket.bind(&any4.into())?;
            Ok((socket, false))
        }
    }
}

/// The address a dual-stack socket sends to for `addr`.
pub fn to_dual_stack(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port()),
        SocketAddr::V6(_) => addr,
    }
}

/// Makes closing the connection send a reset instead of a FIN, as sing-box does for a
/// connection it refuses.
pub fn reset_on_close(stream: &TcpStream) -> io::Result<()> {
    socket2::SockRef::from(stream).set_linger(Some(std::time::Duration::ZERO))
}

/// `struct tcp_brutal_params` of the tcp-brutal kernel module.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BrutalParams {
    /// Bytes per second.
    pub rate: u64,
    pub cwnd_gain: u32,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<BrutalParams>() == 16);

const TCP_BRUTAL_PARAMS: i32 = 23301;

impl BrutalParams {
    /// The structure as the kernel reads it, padding included.
    fn bytes(&self) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&self.rate.to_ne_bytes());
        bytes[8..12].copy_from_slice(&self.cwnd_gain.to_ne_bytes());
        bytes
    }
}

/// Hands the socket's congestion control to TCP Brutal at `rate` bytes per second, as sing-mux
/// does; the cwnd gain is Hysteria 2's default.
pub fn set_tcp_brutal(socket: &impl AsFd, rate: u64) -> io::Result<()> {
    rustix::net::sockopt::set_tcp_congestion(socket, "brutal").map_err(|error| {
        io::Error::new(
            io::Error::from(error).kind(),
            format!("setsockopt IPPROTO_TCP TCP_CONGESTION brutal: {error}: please make sure you have installed the tcp-brutal kernel module"),
        )
    })?;
    let params = BrutalParams {
        rate,
        cwnd_gain: 20,
    };
    ours_sys::setsockopt(
        socket,
        libc::IPPROTO_TCP,
        TCP_BRUTAL_PARAMS,
        &params.bytes(),
    )
    .map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("setsockopt IPPROTO_TCP TCP_BRUTAL_PARAMS: {error}"),
        )
    })
}

/// `SO_RCVLOWAT`: a TCP socket is readable once it holds `bytes`, or its peer has closed.
pub fn set_receive_low_water(socket: &impl AsFd, bytes: usize) -> io::Result<()> {
    let bytes = i32::try_from(bytes).unwrap_or(i32::MAX);
    set_int(socket, libc::SOL_SOCKET, libc::SO_RCVLOWAT, bytes)
}

pub fn receive_low_water(socket: &impl AsFd) -> io::Result<usize> {
    Ok(int(socket, libc::SOL_SOCKET, libc::SO_RCVLOWAT)?
        .try_into()
        .unwrap_or(0))
}

/// Copies what the socket holds without taking it and without waiting.
pub fn peek_now(socket: &impl AsFd, buf: &mut [u8]) -> io::Result<usize> {
    use rustix::net::RecvFlags;
    Ok(rustix::net::recv(socket, buf, RecvFlags::PEEK | RecvFlags::DONTWAIT)?.0)
}

/// Ends the sending side of a connection with a FIN.
pub fn shutdown_write(stream: &TcpStream) -> io::Result<()> {
    socket2::SockRef::from(stream).shutdown(std::net::Shutdown::Write)
}

/// Where a connection a netfilter `redirect` or `dnat` brought here was going
/// (`SO_ORIGINAL_DST`). The family is the connection's own: an IPv4 client of a dual-stack
/// socket is asked through IPv4.
pub fn original_destination(stream: &TcpStream) -> io::Result<SocketAddr> {
    let local = stream.local_addr()?;
    let v4 = match local {
        SocketAddr::V4(_) => true,
        SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().is_some(),
    };
    if v4 {
        Ok(rustix::net::sockopt::ip_original_dst(stream)?.into())
    } else {
        let address = rustix::net::sockopt::ipv6_original_dst(stream)?;
        Ok(SocketAddr::from((*address.ip(), address.port())))
    }
}

/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socket(options: &SocketOptions, role: TcpRole) -> Socket {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        new_tcp_socket(addr, options, role).unwrap()
    }

    #[test]
    fn keep_alive_takes_sing_box_defaults() {
        let socket = socket(
            &SocketOptions {
                tcp_keep_alive: None,
                tcp_keep_alive_interval: None,
                ..SocketOptions::default()
            },
            TcpRole::Connect,
        );
        assert!(socket.keepalive().unwrap());
        assert_eq!(socket.tcp_keepalive_time().unwrap(), TCP_KEEP_ALIVE_IDLE);
        assert_eq!(
            socket.tcp_keepalive_interval().unwrap(),
            TCP_KEEP_ALIVE_INTERVAL
        );
    }

    #[test]
    fn keep_alive_takes_the_configured_values() {
        let options = SocketOptions {
            tcp_keep_alive: Some(Duration::from_secs(30)),
            tcp_keep_alive_interval: Some(Duration::from_secs(10)),
            ..SocketOptions::default()
        };
        let socket = socket(&options, TcpRole::Listen);
        assert!(socket.keepalive().unwrap());
        assert_eq!(
            socket.tcp_keepalive_time().unwrap(),
            Duration::from_secs(30)
        );
        assert_eq!(
            socket.tcp_keepalive_interval().unwrap(),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn disable_keep_alive_wins_over_the_times() {
        let options = SocketOptions {
            disable_keep_alive: true,
            tcp_keep_alive: Some(Duration::from_secs(30)),
            tcp_keep_alive_interval: Some(Duration::from_secs(10)),
            ..SocketOptions::default()
        };
        assert!(!socket(&options, TcpRole::Connect).keepalive().unwrap());
    }

    #[test]
    fn fast_open_is_set_on_both_sides() {
        let options = SocketOptions {
            tcp_fast_open: true,
            ..SocketOptions::default()
        };
        let listener = socket(&options, TcpRole::Listen);
        assert_eq!(
            int(&listener, libc::IPPROTO_TCP, libc::TCP_FASTOPEN).unwrap(),
            TCP_FASTOPEN_QUEUE
        );
        let connect = socket(&options, TcpRole::Connect);
        assert_eq!(
            int(&connect, libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT).unwrap(),
            1
        );
    }

    #[test]
    fn a_udp_bind_address_keeps_its_family_but_the_other_family_still_binds() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let options = SocketOptions {
                inet4_bind_address: Some("127.0.0.2".parse().unwrap()),
                ..SocketOptions::default()
            };
            let (v4, dual) = bind_udp_in(&options, None, Some(Family::V4)).unwrap();
            assert_eq!(
                v4.local_addr().unwrap().ip(),
                "127.0.0.2".parse::<std::net::IpAddr>().unwrap()
            );
            assert!(!dual);
            // A destination of the other family must not be forced onto the IPv4 socket.
            let (v6, dual) = bind_udp_in(&options, None, Some(Family::V6)).unwrap();
            assert!(
                v6.local_addr().unwrap().is_ipv6(),
                "{}",
                v6.local_addr().unwrap()
            );
            assert!(!dual);
        });
    }

    #[test]
    fn a_udp_socket_in_a_namespace_is_adopted_by_the_runtime_here() {
        // Adopting a socket for tokio needs the runtime, and making it must not: a socket made on
        // the namespace thread used to be adopted there, which panicked and aborted the release
        // build. Entry is simulated, since the host may not enter even its own namespace: the
        // point is the thread the socket is made on and the context `from_std` runs in.
        netns::simulate_entry();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (socket, _) = bind_udp_in_async(
                &SocketOptions::default(),
                Some(std::path::Path::new("/simulated/ns")),
                None,
            )
            .await
            .expect("the socket is made on the namespace thread and adopted here");
            // Bound, and usable from this runtime: a socket adopted in the namespace thread would
            // never have got this far.
            assert!(socket.local_addr().unwrap().port() != 0);
            // A datagram actually leaves through the runtime's socket: a socket adopted in the
            // namespace thread would never have got this far.
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket
                .send_to(b"x", peer.local_addr().unwrap())
                .await
                .unwrap();
            let mut buf = [0u8; 1];
            let (read, _) = tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..read], b"x");
        });
    }

    #[test]
    fn keep_alive_reaches_an_accepted_connection() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let options = SocketOptions {
                tcp_keep_alive: Some(Duration::from_secs(30)),
                tcp_congestion: Some("reno".to_string()),
                ..SocketOptions::default()
            };
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let client = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
            let (accepted, _) = listener.accept().await.unwrap();
            let _client = client.await.unwrap();
            apply_accepted(&accepted, &options).unwrap();
            assert_eq!(
                rustix::net::sockopt::tcp_congestion(&accepted).unwrap(),
                "reno"
            );
            let accepted = socket2::SockRef::from(&accepted);
            assert!(accepted.keepalive().unwrap());
            assert_eq!(
                accepted.tcp_keepalive_time().unwrap(),
                Duration::from_secs(30)
            );
        });
    }

    #[test]
    fn congestion_control_is_set_on_both_sides() {
        let options = SocketOptions {
            tcp_congestion: Some("reno".to_string()),
            ..SocketOptions::default()
        };
        for role in [TcpRole::Connect, TcpRole::Listen] {
            assert_eq!(
                rustix::net::sockopt::tcp_congestion(socket(&options, role)).unwrap(),
                "reno"
            );
        }
    }

    #[test]
    fn an_unknown_congestion_control_names_the_module_to_load() {
        let options = SocketOptions {
            tcp_congestion: Some("nosuchcc".to_string()),
            ..SocketOptions::default()
        };
        let error = new_tcp_socket(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &options,
            TcpRole::Connect,
        )
        .err()
        .unwrap();
        assert!(
            error.to_string().contains("modprobe tcp_nosuchcc"),
            "{error}"
        );
    }

    #[test]
    fn congestion_control_is_checked_against_the_kernel_s_list() {
        assert_eq!(congestion_listed("bbr", "reno cubic bbr\n"), Ok(()));
        let error = congestion_listed("bbr", "reno cubic\n").unwrap_err();
        assert!(
            error.contains("available: reno cubic") && error.contains("modprobe tcp_bbr"),
            "{error}"
        );
        assert!(congestion_listed("", "reno").is_err());
        assert_eq!(check_tcp_congestion("reno"), Ok(()));
    }

    #[test]
    fn brutal_params_match_the_kernel_struct() {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        if congestion_listed(
            "brutal",
            &std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
                .unwrap_or_default(),
        )
        .is_err()
        {
            let error = set_tcp_brutal(&socket, 1 << 20).unwrap_err().to_string();
            assert!(error.contains("tcp-brutal kernel module"), "{error}");
        }
    }
}
