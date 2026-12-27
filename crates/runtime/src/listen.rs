//! What every inbound that listens on a TCP port shares: its sockets on each shard, handed over
//! from the inbound it replaces on a reload, the accept loop and the tasks `close` stops. Policy
//! that applies to every accepted connection belongs in [`accept`], so no protocol has to repeat it.

use ours_api::lock;
use std::cell::Cell;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};

use ours_net_sys::SocketOptions;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info};

use ours_api::adapter::BoxFuture;
use ours_api::component::ComponentId;
use ours_api::shard::{Handover, Plane, ShardInfo, Sockets};
use ours_net_sys::retry::Retry;

/// One shard's sockets of an inbound: opened by it, or taken over from the inbound a reload
/// starts it in place of, which keeps accepting on them until it closes.
pub struct Binding {
    id: ComponentId,
    plane: Arc<Plane>,
    listen: SocketAddr,
    options: SocketOptions,
    inherited: Option<Sockets>,
    opened: Sockets,
    /// The first shard looks for another holder of the address before opening it: the others
    /// share it with `SO_REUSEPORT`, which would share it with that holder too.
    first: bool,
}

impl Binding {
    pub fn new(
        id: &ComponentId,
        listen: SocketAddr,
        options: &SocketOptions,
        shard: &ShardInfo,
        handover: &Handover,
    ) -> Binding {
        let plane = Arc::clone(handover.plane(shard.index));
        let inherited = if shard.owned { None } else { plane.take(id) };
        let mut listen = listen;
        // A free port is picked once, by the first shard: the others listen on the one it got.
        if listen.port() == 0
            && shard.index > 0
            && let Some(port) = handover.plane(0).port(id)
        {
            listen.set_port(port);
        }
        Binding {
            id: id.clone(),
            plane,
            listen,
            options: SocketOptions {
                reuse_port: shard.count > 1,
                ..options.clone()
            },
            inherited,
            opened: Sockets::default(),
            first: shard.index == 0,
        }
    }

    fn open<T>(
        &mut self,
        tcp: bool,
        open: impl FnOnce(SocketAddr, &SocketOptions) -> io::Result<(T, OwnedFd)>,
    ) -> io::Result<(T, OwnedFd)> {
        if self.first && self.listen.port() != 0 {
            ours_net_sys::check_free(self.listen, tcp, &self.options)?;
        }
        let (socket, fd) = open(self.listen, &self.options)?;
        if self.listen.port() == 0
            && let Some(port) = ours_net_sys::bound_port(&fd)
        {
            self.listen.set_port(port);
        }
        Ok((socket, fd))
    }

    pub fn tcp(&mut self) -> io::Result<TcpListener> {
        self.socket(
            true,
            ours_net_sys::tcp_listener_handed,
            ours_net_sys::inherited_tcp_listener,
        )
    }

    /// [`Binding::tcp`] of the inbound `name`, which the first shard logs as started.
    pub fn tcp_server(&mut self, name: &str) -> io::Result<TcpListener> {
        let listener = self.tcp()?;
        if self.first {
            tracing::info!("{name}: tcp server started at {}", listener.local_addr()?);
        }
        Ok(listener)
    }

    pub fn udp(&mut self) -> io::Result<UdpSocket> {
        self.socket(
            false,
            ours_net_sys::udp_listener_handed,
            ours_net_sys::inherited_udp_socket,
        )
    }

    /// The TCP or UDP socket `open` opens, or `inherit` takes over from the handed-over one.
    pub fn socket<T>(
        &mut self,
        tcp: bool,
        open: impl FnOnce(SocketAddr, &SocketOptions) -> io::Result<(T, OwnedFd)>,
        inherit: impl FnOnce(&OwnedFd) -> io::Result<T>,
    ) -> io::Result<T> {
        if let Some(sockets) = &self.inherited {
            let (fd, name) = match tcp {
                true => (&sockets.tcp, "TCP"),
                false => (&sockets.udp, "UDP"),
            };
            let fd = fd
                .as_ref()
                .ok_or_else(|| io::Error::other(format!("no {name} socket was handed over")))?;
            return inherit(fd);
        }
        let (socket, fd) = self.open(tcp, open)?;
        match tcp {
            true => self.opened.tcp = Some(fd),
            false => self.opened.udp = Some(fd),
        }
        Ok(socket)
    }

    /// Keeps the sockets for the reload that replaces this inbound in turn: what was handed over
    /// stays kept as it was.
    pub fn keep(mut self) {
        let held = self
            .inherited
            .take()
            .unwrap_or_else(|| std::mem::take(&mut self.opened));
        if held.tcp.is_some() || held.udp.is_some() {
            self.plane.keep(self.id.clone(), held);
        }
    }
}

impl Drop for Binding {
    fn drop(&mut self) {
        // A start that failed before `keep` gives back what it took over: the running inbound
        // still accepts on those sockets, and the next reload has to find them.
        if let Some(sockets) = self.inherited.take() {
            self.plane.keep(self.id.clone(), sockets);
        }
    }
}

/// How long an accepted connection has to send its first request when the listener does not
/// say: nginx's `client_header_timeout`, which Xray's `handshake` follows so that a client that
/// stays silent is dropped when a web server would drop it.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// What the connection a task serves has left of its handshake.
struct Handshake {
    deadline: Cell<Option<tokio::time::Instant>>,
    permit: Cell<Option<OwnedSemaphorePermit>>,
    /// Closed with the accept loop: a reload that closes the inbound ends the first requests
    /// it has not read yet, which would otherwise be served by its old users and the new routes.
    open: Option<watch::Receiver<()>>,
}

tokio::task_local! {
    static HANDSHAKE: Handshake;
}

/// Runs a step of reading the first request of the connection being served: the steps share
/// the time the listener allows from accept, and a peer that takes longer fails with
/// `TimedOut`, to be closed without an answer as Xray and nginx close it; once the inbound's
/// accept loop is gone, with `ConnectionAborted`. Outside a task [`accept`] started or
/// [`timed`] runs, or after [`handshake_done`], the step runs as it is.
pub async fn handshake<T>(step: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    let Some((deadline, open)) = HANDSHAKE
        .try_with(|handshake| Some((handshake.deadline.get()?, handshake.open.clone())))
        .ok()
        .flatten()
    else {
        return step.await;
    };
    let closed = async move {
        match open {
            Some(mut open) => while open.changed().await.is_ok() {},
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        result = tokio::time::timeout_at(deadline, step) => result.unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "handshake timed out",
            ))
        }),
        () = closed => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "the inbound closed",
        )),
    }
}

/// The time `options` give a connection from accept to its first request.
pub fn handshake_timeout(options: &SocketOptions) -> Duration {
    options.handshake_timeout.unwrap_or(HANDSHAKE_TIMEOUT)
}

/// Runs `task`, which serves a connection [`accept`] did not take, such as a stream of a
/// transport, with `timeout` from now for the steps of its first request. It counts against no
/// `max_handshakes`: a transport's own limit is the streams a connection may open.
pub fn timed<F: Future>(timeout: Duration, task: F) -> impl Future<Output = F::Output> {
    HANDSHAKE.scope(
        Handshake {
            deadline: Cell::new(Some(tokio::time::Instant::now() + timeout)),
            permit: Cell::new(None),
            open: None,
        },
        task,
    )
}

/// Serves a connection another inbound hands over (`detour`) as [`accept`] serves its own: its
/// first request timed by `options`, a panic in it ending only it.
pub fn serve_injected(options: &SocketOptions, task: impl Future<Output = ()> + Send + 'static) {
    ours_api::task::spawn_isolated(timed(handshake_timeout(options), task));
}

/// Says the connection being served sent its first request: it is no longer timed, nor
/// counted against the listener's `max_handshakes`.
pub fn handshake_done() {
    let _ = HANDSHAKE.try_with(|handshake| {
        handshake.deadline.set(None);
        drop(handshake.permit.take());
    });
}

/// What a transport does once the inbound knows the client of a stream it carries.
pub type Authenticated = Box<dyn FnOnce() + Send + Sync>;

tokio::task_local! {
    static AUTHENTICATED: Cell<Option<Authenticated>>;
}

/// Runs `task`, which serves a stream of a transport, with `hook` for [`authenticated`] to call.
pub fn authenticating<F: Future>(
    hook: Option<Authenticated>,
    task: F,
) -> impl Future<Output = F::Output> {
    AUTHENTICATED.scope(Cell::new(hook), task)
}

/// Says the client of the stream being served proved itself a user of the inbound: the
/// transport under it stops holding it to what it allows a client nobody knows. A fallback is
/// not this: whoever sends anything gets one.
pub fn authenticated() {
    if let Some(hook) = AUTHENTICATED.try_with(Cell::take).ok().flatten() {
        hook();
    }
}

/// The limit of handshakes of one inbound, which every shard's accept loop shares: they find it
/// by the inbound's name. A reload that keeps the limit keeps the count across the inbounds.
fn handshake_limit(name: &Arc<str>, max: usize) -> Arc<Semaphore> {
    /// Each inbound's limit and the semaphore that keeps it, while one of its loops holds it.
    type Limits = HashMap<Arc<str>, (usize, Weak<Semaphore>)>;
    static LIMITS: LazyLock<Mutex<Limits>> = LazyLock::new(Default::default);
    let mut limits = lock(&LIMITS);
    limits.retain(|_, (_, limit)| limit.strong_count() > 0);
    if let Some((kept, limit)) = limits.get(name)
        && *kept == max
        && let Some(limit) = limit.upgrade()
    {
        return limit;
    }
    let limit = Arc::new(Semaphore::new(max));
    limits.insert(Arc::clone(name), (max, Arc::downgrade(&limit)));
    limit
}

/// Accepts connections on `listener` until the task running it is aborted, and serves each with
/// `serve` on the shard the balancer picks, before anything is read from it. `name` is what the
/// errors are logged under, as `inbound/<type>[<tag>]`. The connection's first request is timed
/// and counted by the steps `serve` runs through [`handshake`] until [`handshake_done`].
pub async fn accept<S, F>(listener: TcpListener, name: Arc<str>, options: SocketOptions, serve: S)
where
    S: Fn(TcpStream, SocketAddr) -> F + Send + Sync + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let serve = Arc::new(serve);
    let timeout = handshake_timeout(&options);
    let limit = options
        .max_handshakes
        .map(|max| handshake_limit(&name, max));
    let mut accepting = Accepting::default();
    let (_open, open) = watch::channel(());
    // A test names an inbound whose connections panic, to see that a panic ends only them.
    #[cfg(debug_assertions)]
    let panics = std::env::var("OURS_TEST_PANIC").is_ok_and(|inbound| *inbound == *name);
    loop {
        // Past the limit, new connections wait in the kernel's backlog rather than being taken
        // and closed: an overloaded server, not one that answers differently. The permit is
        // taken after accept, so a shard nobody connects to does not hold one; each shard keeps
        // at most the one it accepted waiting.
        let (stream, source) = accepting.next(&listener, &name).await;
        let permit = match &limit {
            Some(limit) => Arc::clone(limit).acquire_owned().await.ok(),
            None => None,
        };
        let _ = stream.set_nodelay(true);
        // A handed-over socket carries the flags of the inbound that opened it, so the
        // connections are configured here, where this inbound knows its own options.
        let _ = ours_net_sys::apply_accepted(&stream, &options);
        let serve = Arc::clone(&serve);
        let handshake = Handshake {
            deadline: Cell::new(Some(tokio::time::Instant::now() + timeout)),
            permit: Cell::new(permit),
            open: Some(open.clone()),
        };
        crate::balance::spawn_accepted(stream, move |stream| {
            HANDSHAKE.scope(handshake, async move {
                #[cfg(debug_assertions)]
                assert!(!panics, "OURS_TEST_PANIC");
                serve(stream, source).await
            })
        });
    }
}

/// Logs a connection that `name` (`inbound/<type>[<tag>]`) closed before dispatching it: a
/// failed handshake or authentication. On a public port these are scanners and probes, at a
/// rate the scanners set, and for REALITY the visitors of the site it forwards: each is logged
/// at debug, and at info the first of each minute per inbound, with how many came since the last.
pub fn refused(name: &str, source: SocketAddr, error: &dyn std::fmt::Display) {
    const EVERY: Duration = Duration::from_secs(60);
    /// Per inbound: when the last line was logged at info, and how many were refused since.
    type Refused = HashMap<Box<str>, (Instant, u64)>;
    static REFUSED: LazyLock<Mutex<Refused>> = LazyLock::new(Default::default);
    ours_metrics::add("inbound_refused", tag_of(name), 1);
    let mut refused = lock(&REFUSED);
    let since = match refused.get_mut(name) {
        Some((logged, since)) if logged.elapsed() < EVERY => {
            *since += 1;
            drop(refused);
            return debug!("{name}: process connection from {source}: {error}");
        }
        Some((_, since)) => *since,
        None => 0,
    };
    refused.insert(name.into(), (Instant::now(), 0));
    drop(refused);
    match since {
        0 => info!("{name}: process connection from {source}: {error}"),
        _ => info!(
            "{name}: process connection from {source}: {error} ({since} more refused since the last such line; debug logs each)"
        ),
    }
}

/// The tag in `inbound/<type>[<tag>]`; a type has no brackets, a tag may.
fn tag_of(name: &str) -> &str {
    name.split_once('[')
        .map_or(name, |(_, tag)| tag.strip_suffix(']').unwrap_or(tag))
}

/// The failures of one accept loop so far.
#[derive(Default)]
pub struct Accepting(Retry);

impl Accepting {
    /// Waits for the next connection, backing off after failures and logging once per streak,
    /// then once every 10 seconds.
    pub async fn next(&mut self, listener: &TcpListener, name: &str) -> (TcpStream, SocketAddr) {
        loop {
            match listener.accept().await {
                Ok(accepted) => {
                    self.0 = Retry::default();
                    return accepted;
                }
                Err(error) => self.0.failed(name, "accept", error).await,
            }
        }
    }
}

/// The tasks an inbound runs on its sockets, on every shard.
#[derive(Default)]
pub struct Tasks(Mutex<Vec<JoinHandle<()>>>);

impl Tasks {
    pub fn spawn<T: Future<Output = ()> + Send + 'static>(&self, task: T) {
        let task = ours_api::task::spawn(task);
        lock(&self.0).push(task);
    }

    /// Stops them all; resolves once they are gone, and with them the sockets they held.
    pub fn close(&self) -> BoxFuture<'static, ()> {
        let tasks: Vec<_> = lock(&self.0).drain(..).collect();
        tasks.iter().for_each(JoinHandle::abort);
        Box::pin(async move {
            for task in tasks {
                let _ = task.await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::component::ComponentKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn a_tag_with_brackets_is_counted_whole() {
        assert_eq!(tag_of("inbound/socks[a[b]]"), "a[b]");
        assert_eq!(tag_of("inbound/vless[in]"), "in");
    }

    fn shard(owned: bool) -> ShardInfo {
        ShardInfo {
            index: 0,
            count: 1,
            cpu: None,
            owned,
        }
    }

    fn shards(count: usize) -> impl Iterator<Item = ShardInfo> {
        (0..count).map(move |index| ShardInfo {
            index,
            count,
            cpu: None,
            owned: true,
        })
    }

    /// What another instance holds: its own shards open with `SO_REUSEPORT` too.
    fn foreign() -> SocketOptions {
        SocketOptions {
            reuse_port: true,
            ..SocketOptions::default()
        }
    }

    #[tokio::test]
    async fn a_shard_nobody_connects_to_holds_no_handshake_permit() {
        let options = SocketOptions {
            max_handshakes: Some(1),
            ..SocketOptions::default()
        };
        let tasks = Tasks::default();
        let mut addresses = Vec::new();
        for _ in 0..2 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            addresses.push(listener.local_addr().unwrap());
            tasks.spawn(accept(
                listener,
                Arc::from("inbound/test[starved]"),
                options.clone(),
                |mut stream, _| async move {
                    handshake_done();
                    let _ = stream.write_all(b"1").await;
                },
            ));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut client = tokio::net::TcpStream::connect(addresses[1]).await.unwrap();
        let served =
            tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut [0u8; 1])).await;
        tasks.close().await;
        assert!(
            served.is_ok(),
            "the second loop waited for the first one's permit"
        );
    }

    #[tokio::test]
    async fn an_address_another_instance_holds_is_refused() {
        for count in [1, 4] {
            let (held, _) =
                ours_net_sys::tcp_listener_handed("127.0.0.1:0".parse().unwrap(), &foreign())
                    .unwrap();
            let listen = held.local_addr().unwrap();
            let id = ComponentId::new(ComponentKind::Inbound, "in");
            let handover = Handover::new(count);
            let error = Binding::new(
                &id,
                listen,
                &SocketOptions::default(),
                &shards(count).next().unwrap(),
                &handover,
            )
            .tcp()
            .err();
            assert_eq!(
                error.map(|error| error.kind()),
                Some(io::ErrorKind::AddrInUse),
                "tcp {listen} with {count} shards"
            );

            let (held, _) =
                ours_net_sys::udp_listener_handed("127.0.0.1:0".parse().unwrap(), &foreign())
                    .unwrap();
            let listen = held.local_addr().unwrap();
            let error = Binding::new(
                &id,
                listen,
                &SocketOptions::default(),
                &shards(count).next().unwrap(),
                &handover,
            )
            .udp()
            .err();
            assert_eq!(
                error.map(|error| error.kind()),
                Some(io::ErrorKind::AddrInUse),
                "udp {listen} with {count} shards"
            );
        }
    }

    #[tokio::test]
    async fn the_shards_of_a_free_port_share_the_one_the_first_got() {
        let id = ComponentId::new(ComponentKind::Inbound, "in");
        let handover = Handover::new(3);
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut ports = Vec::new();
        let mut held = Vec::new();
        for shard in shards(3) {
            let mut binding =
                Binding::new(&id, listen, &SocketOptions::default(), &shard, &handover);
            let tcp = binding.tcp().unwrap();
            let udp = binding.udp().unwrap();
            ports.push((
                tcp.local_addr().unwrap().port(),
                udp.local_addr().unwrap().port(),
            ));
            binding.keep();
            held.push((tcp, udp));
        }
        let first = ports[0].0;
        assert!(
            ports.iter().all(|&(tcp, udp)| tcp == first && udp == first),
            "ports of each shard: {ports:?}"
        );
    }

    #[tokio::test]
    async fn a_failed_start_gives_the_handed_sockets_back() {
        let id = ComponentId::new(ComponentKind::Inbound, "in");
        let handover = Handover::new(1);
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut running = Binding::new(
            &id,
            listen,
            &SocketOptions::default(),
            &shard(true),
            &handover,
        );
        let listener = running.tcp().unwrap();
        let address = listener.local_addr().unwrap();
        running.keep();

        let mut failed = Binding::new(
            &id,
            address,
            &SocketOptions::default(),
            &shard(false),
            &handover,
        );
        assert!(failed.udp().is_err(), "no UDP socket was handed over");
        drop(failed);

        let mut next = Binding::new(
            &id,
            address,
            &SocketOptions::default(),
            &shard(false),
            &handover,
        );
        let taken = next.tcp().map(|listener| listener.local_addr().unwrap());
        assert_eq!(
            taken.map_err(|error| error.kind()),
            Ok(address),
            "the next reload takes the running inbound's socket over"
        );
    }

    #[tokio::test]
    async fn a_successor_accepts_on_the_socket_it_was_handed() {
        let id = ComponentId::new(ComponentKind::Inbound, "in");
        let handover = Handover::new(1);
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut first = Binding::new(
            &id,
            listen,
            &SocketOptions::default(),
            &shard(true),
            &handover,
        );
        let listener = first.tcp().unwrap();
        let address = listener.local_addr().unwrap();
        first.keep();
        let running = Tasks::default();
        running.spawn(accept(
            listener,
            Arc::from("inbound/test[in]"),
            SocketOptions::default(),
            |mut stream, _| async move {
                let _ = stream.write_all(b"1").await;
            },
        ));

        let mut second = Binding::new(
            &id,
            listen,
            &SocketOptions::default(),
            &shard(false),
            &handover,
        );
        let listener = second.tcp().unwrap();
        assert_eq!(
            listener.local_addr().unwrap(),
            address,
            "the successor took the same socket over"
        );
        assert!(second.udp().is_err(), "no UDP socket was handed over");
        second.keep();
        let successor = Tasks::default();
        successor.spawn(accept(
            listener,
            Arc::from("inbound/test[in]"),
            SocketOptions::default(),
            |mut stream, source| async move {
                assert!(stream.nodelay().unwrap());
                let _ = stream.write_all(source.ip().to_string().as_bytes()).await;
            },
        ));
        running.close().await;

        let mut client = TcpStream::connect(address).await.unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).await.unwrap();
        assert_eq!(
            reply, "127.0.0.1",
            "the successor serves once the running inbound closed"
        );
        assert!(
            handover
                .plane(0)
                .take(&id)
                .is_some_and(|sockets| sockets.tcp.is_some()),
            "kept for the next successor"
        );
        successor.close().await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_injected_connection_is_timed_and_isolated() {
        let options = SocketOptions {
            handshake_timeout: Some(Duration::from_secs(3)),
            ..SocketOptions::default()
        };
        let (done, outcome) = tokio::sync::oneshot::channel();
        let started = tokio::time::Instant::now();
        serve_injected(&options, async move {
            let read = handshake(std::future::pending::<io::Result<()>>()).await;
            let _ = done.send((
                read.map_err(|error| error.kind()),
                ours_api::panic::isolated(),
            ));
        });
        let (read, isolated) = tokio::time::timeout(Duration::from_secs(60), outcome)
            .await
            .expect("still read after a minute")
            .unwrap();
        assert_eq!(read, Err(io::ErrorKind::TimedOut));
        assert_eq!(started.elapsed(), Duration::from_secs(3));
        assert!(isolated, "a panic in it ends only it");
    }

    #[tokio::test]
    async fn a_closed_inbound_ends_the_first_requests_it_has_not_read() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let running = Tasks::default();
        let (accepted, mut taken) = tokio::sync::mpsc::unbounded_channel();
        running.spawn(accept(
            listener,
            Arc::from("inbound/test[closing]"),
            SocketOptions::default(),
            move |mut stream, _| {
                let accepted = accepted.clone();
                async move {
                    accepted.send(()).unwrap();
                    let _ = handshake(stream.read_exact(&mut [0u8; 1])).await;
                }
            },
        ));
        let mut pending = TcpStream::connect(address).await.unwrap();
        taken.recv().await.unwrap();
        running.close().await;
        let closed =
            tokio::time::timeout(Duration::from_secs(5), pending.read(&mut [0u8; 1])).await;
        assert!(
            matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
            "a connection still reading its first request outlived its inbound: {closed:?}"
        );
    }

    /// What the handler of a connection met, by the byte its client sent first.
    #[derive(Debug, PartialEq)]
    enum Met {
        Accepted,
        TimedOut,
        Request(u8),
    }

    #[tokio::test]
    async fn the_first_request_is_timed_and_counted_until_done() {
        const TIMEOUT: Duration = Duration::from_millis(300);
        let within = Duration::from_secs(10);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let options = SocketOptions {
            handshake_timeout: Some(TIMEOUT),
            max_handshakes: Some(1),
            ..SocketOptions::default()
        };
        let running = Tasks::default();
        let (met, mut order) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(tokio::sync::Notify::new());
        let released = Arc::clone(&release);
        running.spawn(accept(
            listener,
            Arc::from("inbound/test[first-request]"),
            options,
            move |mut stream, _| {
                let (met, released) = (met.clone(), Arc::clone(&released));
                async move {
                    met.send(Met::Accepted).unwrap();
                    let mut first = [0u8; 1];
                    match handshake(stream.read_exact(&mut first)).await {
                        Ok(_) => met.send(Met::Request(first[0])).unwrap(),
                        Err(_) => return met.send(Met::TimedOut).unwrap(),
                    }
                    handshake_done();
                    let _ = stream.write_all(b"1").await;
                    let step = async {
                        released.notified().await;
                        stream.write_all(b"2").await
                    };
                    let _ = handshake(step).await;
                }
            },
        ));
        let mut next = async || {
            tokio::time::timeout(within, order.recv())
                .await
                .expect("nothing more was served")
                .unwrap()
        };

        let mut silent = TcpStream::connect(address).await.unwrap();
        assert_eq!(next().await, Met::Accepted);
        let mut second = TcpStream::connect(address).await.unwrap();
        second.write_all(b"s").await.unwrap();
        assert_eq!(
            [next().await, next().await, next().await],
            [Met::TimedOut, Met::Accepted, Met::Request(b's')],
            "the second waits while the silent one holds the only handshake"
        );
        let closed = tokio::time::timeout(within, silent.read(&mut [0u8; 1])).await;
        assert!(
            matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
            "the silent connection was not closed: {closed:?}"
        );

        // The second is still being served: a handshake done no longer counts.
        let mut third = TcpStream::connect(address).await.unwrap();
        third.write_all(b"t").await.unwrap();
        assert_eq!(
            [next().await, next().await],
            [Met::Accepted, Met::Request(b't')]
        );

        tokio::time::sleep(TIMEOUT * 2).await;
        release.notify_waiters();
        let mut reply = [0u8; 2];
        tokio::time::timeout(within, second.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            &reply, b"12",
            "served on past the timeout once its first request came"
        );
        running.close().await;
    }
}
