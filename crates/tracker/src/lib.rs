//! Live connections: what each was routed with and how to close it.
//!
//! The table is shared by every shard, so it is split into stripes by connection id to keep
//! shards from contending for one lock on every connection opened and closed.
//!
//! A connection's entry is made before its task starts, not after it is routed: the task's abort
//! handle then goes straight into the entry, and a reload marks the entry itself. A connection
//! costs its entry and nothing else — there is no closer next to it.
//!
//! An entry stays invisible to replays and statistics until routing fills in what it goes
//! through: a connection still sniffing or resolving is not routed yet, and a reload must not
//! judge it.

pub mod observe;

use ours_api::lock;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::task::AbortHandle;

use ours_api::adapter::Outbound;
use ours_api::session::Metadata;

const STRIPES: usize = 64;

pub struct Connection {
    pub metadata: Arc<Metadata>,
    /// Frozen selected route; for moving UDP, the latest requested route, even while dialing.
    pub outbound: Arc<dyn Outbound>,
    /// The task relaying the connection, once it has one.
    abort: Option<AbortHandle>,
    /// A reload asked for the connection to be closed.
    closing: bool,
    /// Routing picked what it goes through.
    routed: bool,
    /// For a packet flow: where to send the outbound a reload moves it to. A stream cannot be
    /// moved, so it has none and a reload closes it instead.
    pub redirect: Option<Redirect>,
}

impl Connection {
    /// Whether a reload asked for this connection to be closed; a reload skips it from then on.
    pub fn is_closing(&self) -> bool {
        self.closing
    }

    /// Closes it: the task is stopped if it has started, and is stopped as soon as it hands its
    /// handle over otherwise.
    pub fn close(&mut self) {
        self.closing = true;
        if let Some(abort) = self.abort.take() {
            abort.abort();
        }
    }
}

/// Carries an outbound from a reload to the task relaying a packet flow.
#[derive(Clone)]
pub struct Redirect(tokio::sync::watch::Sender<Option<Arc<dyn Outbound>>>);

type RedirectWatch = tokio::sync::watch::Receiver<Option<Arc<dyn Outbound>>>;
pub struct RedirectReceiver {
    changed: ours_api::BoxFuture<'static, (RedirectWatch, Option<Arc<dyn Outbound>>)>,
}
impl RedirectReceiver {
    fn wait(
        mut receiver: RedirectWatch,
    ) -> ours_api::BoxFuture<'static, (RedirectWatch, Option<Arc<dyn Outbound>>)> {
        Box::pin(async move {
            let item = if receiver.changed().await.is_ok() {
                receiver.borrow_and_update().clone()
            } else {
                None
            };
            (receiver, item)
        })
    }
    pub fn poll_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Arc<dyn Outbound>>> {
        let (receiver, item) = std::task::ready!(self.changed.as_mut().poll(cx));
        self.changed = Self::wait(receiver);
        std::task::Poll::Ready(item)
    }
}

impl Redirect {
    /// A channel, and the receiver for the task relaying the flow.
    pub fn channel() -> (Redirect, RedirectReceiver) {
        let (sender, receiver) = tokio::sync::watch::channel(None);
        (
            Redirect(sender),
            RedirectReceiver {
                changed: RedirectReceiver::wait(receiver),
            },
        )
    }

    /// Hands the flow its new outbound; `false` when the flow has ended.
    pub fn send(&self, outbound: Arc<dyn Outbound>) -> bool {
        self.0.send(Some(outbound)).is_ok()
    }
}

pub struct Tracker {
    stripes: Box<[Mutex<HashMap<usize, Connection>>]>,
    monitor: std::sync::OnceLock<Arc<crate::observe::Monitor>>,
}

impl Tracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Tracker {
            stripes: (0..STRIPES).map(|_| Mutex::default()).collect(),
            monitor: Default::default(),
        })
    }

    pub fn enable_monitor(&self) -> Arc<crate::observe::Monitor> {
        Arc::clone(self.monitor.get_or_init(Arc::default))
    }
    pub fn monitor(&self) -> Option<&Arc<crate::observe::Monitor>> {
        self.monitor.get()
    }

    fn stripe(&self, id: usize) -> MutexGuard<'_, HashMap<usize, Connection>> {
        lock(&self.stripes[id % STRIPES])
    }

    /// Makes the entry of a connection that has not been routed yet, so its task can be attached
    /// to it before it starts; it stays invisible until [`Tracker::routed`].
    pub fn register(
        self: &Arc<Self>,
        metadata: Arc<Metadata>,
        redirect: Option<Redirect>,
    ) -> Tracked {
        let id = metadata.id;
        if let Some(monitor) = self.monitor() {
            monitor.register(Arc::clone(&metadata));
        }
        self.stripe(id).insert(
            id,
            Connection {
                metadata,
                outbound: unrouted(),
                abort: None,
                closing: false,
                routed: false,
                redirect,
            },
        );
        Tracked {
            tracker: Arc::clone(self),
            id,
            armed: true,
        }
    }

    /// Shows the connection and what it goes through, unless `current` says, under the lock, that
    /// what routed it has been replaced; then nothing changes and the task routes it again.
    /// [`Tracker::for_each`] takes the same lock after a replacement, so it sees every connection
    /// the old routing routed.
    pub fn routed(
        &self,
        tracked: &Tracked,
        metadata: Arc<Metadata>,
        outbound: Arc<dyn Outbound>,
        current: impl FnOnce() -> bool,
    ) -> Result<(), Arc<Metadata>> {
        let id = tracked.id;
        let mut stripe = self.stripe(id);
        if !current() {
            return Err(metadata);
        }
        let Some(connection) = stripe.get_mut(&id) else {
            return Err(metadata);
        };
        connection.metadata = metadata;
        connection.outbound = outbound;
        connection.routed = true;
        Ok(())
    }

    /// Gives the connection its task; a reload that closed it before this arrives stops the task
    /// at once. `false` when the connection is no longer tracked.
    pub fn attach(&self, id: usize, abort: AbortHandle) -> bool {
        let mut stripe = self.stripe(id);
        let Some(connection) = stripe.get_mut(&id) else {
            return false;
        };
        if connection.closing {
            abort.abort();
        } else {
            connection.abort = Some(abort);
        }
        true
    }

    /// Applies `f` to every routed connection.
    pub fn for_each(&self, mut f: impl FnMut(&mut Connection)) {
        for stripe in self.stripes.iter() {
            lock(stripe)
                .values_mut()
                .filter(|connection| connection.routed)
                .for_each(&mut f);
        }
    }

    /// How many connections are routed and live.
    pub fn len(&self) -> usize {
        self.stripes
            .iter()
            .map(|stripe| {
                lock(stripe)
                    .values()
                    .filter(|connection| connection.routed)
                    .count()
            })
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What an entry carries until routing says what the connection goes through. One shared handle,
/// so registering a connection allocates nothing beyond its hash table slot.
fn unrouted() -> Arc<dyn Outbound> {
    static UNROUTED: std::sync::OnceLock<Arc<dyn Outbound>> = std::sync::OnceLock::new();
    Arc::clone(UNROUTED.get_or_init(|| Arc::new(Unrouted)))
}

struct Unrouted;

impl Outbound for Unrouted {
    fn kind(&self) -> &'static str {
        "unrouted"
    }

    fn tag(&self) -> &str {
        ""
    }

    fn connect_stream<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> ours_api::adapter::BoxFuture<'a, std::io::Result<ours_api::stream::Stream>> {
        unreachable!("an unrouted connection is never relayed")
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> ours_api::adapter::BoxFuture<'a, std::io::Result<Box<dyn ours_api::stream::PacketConn>>>
    {
        unreachable!("an unrouted connection is never relayed")
    }
}

/// Removes its connection from the tracker when dropped, however the connection ends. Cloning it
/// is not a second owner: either guard removes the entry when it goes.
#[derive(Clone)]
pub struct Tracked {
    tracker: Arc<Tracker>,
    id: usize,
    /// False once a [`Guard`](ours_api::dispatch::Guard) took the removal over.
    armed: bool,
}

impl Tracked {
    pub fn counters(&self) -> Option<Arc<crate::observe::Counters>> {
        self.tracker.monitor()?.counters(self.id)
    }
    pub fn observe(&self, f: impl FnOnce(&mut crate::observe::Sample)) {
        if let Some(monitor) = self.tracker.monitor() {
            monitor.update(self.id, f);
        }
    }
    /// The connection's id.
    pub fn id(&self) -> usize {
        self.id
    }

    /// A handle for attaching the task's abort handle from outside it, without keeping the entry
    /// alive past the `Tracked`.
    pub fn registration(&self) -> Registration {
        Registration {
            tracker: Arc::clone(&self.tracker),
            id: self.id,
        }
    }

    /// Hands the removal of the entry to a guard, which takes this one's place.
    pub fn into_guard(mut self) -> ours_api::dispatch::Guard {
        self.armed = false;
        ours_api::dispatch::Guard::new(
            Arc::clone(&self.tracker) as Arc<dyn ours_api::dispatch::Release>,
            self.id,
        )
    }
}

impl ours_api::dispatch::Release for Tracker {
    fn release(&self, id: usize) {
        self.stripe(id).remove(&id);
        if let Some(monitor) = self.monitor() {
            monitor.finish(id);
        }
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        if self.armed {
            ours_api::dispatch::Release::release(self.tracker.as_ref(), self.id);
        }
    }
}

/// Where a connection's task hands its abort handle over, after it was spawned.
pub struct Registration {
    tracker: Arc<Tracker>,
    id: usize,
}

impl Registration {
    pub fn attach(&self, abort: AbortHandle) {
        self.tracker.attach(self.id, abort);
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;
    use ours_api::adapter::BoxFuture;
    use ours_api::session::Network;
    use ours_api::stream::{PacketConn, Stream};

    struct Named(&'static str);

    impl Outbound for Named {
        fn kind(&self) -> &'static str {
            "test"
        }

        fn tag(&self) -> &str {
            self.0
        }

        fn connect_stream<'a>(
            &'a self,
            _metadata: &'a Metadata,
        ) -> BoxFuture<'a, std::io::Result<Stream>> {
            unreachable!()
        }

        fn connect_packet<'a>(
            &'a self,
            _metadata: &'a Metadata,
        ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
            unreachable!()
        }
    }

    fn metadata() -> Arc<Metadata> {
        let addr: SocketAddr = "192.0.2.1:1".parse().unwrap();
        Arc::new(Metadata::new(
            "in".into(),
            "test",
            Network::Tcp,
            addr,
            addr.into(),
        ))
    }

    #[tokio::test]
    async fn a_connection_closed_before_its_task_is_attached_stops_the_task() {
        let tracker = Tracker::new();
        let metadata = metadata();
        let tracked = tracker.register(Arc::clone(&metadata), None);
        tracker
            .routed(&tracked, metadata, Arc::new(Named("out")), || true)
            .unwrap();
        let registration = tracked.registration();
        let task = ours_api::task::spawn(async move {
            let _tracked = tracked;
            std::future::pending::<()>().await
        });
        tracker.for_each(|connection| connection.close());
        registration.attach(task.abort_handle());
        let stopped = tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("the task was stopped");
        assert!(stopped.unwrap_err().is_cancelled());
        assert!(tracker.is_empty());
    }

    #[test]
    fn an_entry_is_invisible_until_routed() {
        let tracker = Tracker::new();
        let metadata = metadata();
        let tracked = tracker.register(Arc::clone(&metadata), None);
        assert!(tracker.is_empty(), "not routed yet");
        tracker
            .routed(&tracked, metadata, Arc::new(Named("out")), || true)
            .unwrap();
        assert_eq!(tracker.len(), 1);
        tracker.for_each(|connection| assert_eq!(connection.outbound.tag(), "out"));
    }

    #[test]
    fn a_connection_routed_by_a_replaced_snapshot_is_not_shown() {
        let tracker = Tracker::new();
        let metadata = metadata();
        let tracked = tracker.register(Arc::clone(&metadata), None);
        assert!(
            tracker
                .routed(&tracked, metadata, Arc::new(Named("out")), || false)
                .is_err()
        );
        assert!(tracker.is_empty());
    }

    #[test]
    fn an_entry_leaves_the_tracker_with_its_guard() {
        let tracker = Tracker::new();
        let metadata = metadata();
        {
            let tracked = tracker.register(Arc::clone(&metadata), None);
            tracker
                .routed(&tracked, metadata, Arc::new(Named("out")), || true)
                .unwrap();
            assert_eq!(tracker.len(), 1);
        }
        assert!(tracker.is_empty());
    }

    #[tokio::test]
    async fn reload_pressure_retains_only_the_latest_udp_destination() {
        let (sender, mut receiver) = Redirect::channel();
        let old: Arc<dyn Outbound> = Arc::new(Named("old"));
        let latest: Arc<dyn Outbound> = Arc::new(Named("latest"));
        for _ in 0..10000 {
            assert!(sender.send(Arc::clone(&old)));
        }
        assert!(sender.send(Arc::clone(&latest)));
        assert_eq!(
            Arc::strong_count(&old),
            1,
            "superseded reloads must release their component graphs"
        );
        let received = std::future::poll_fn(|cx| receiver.poll_recv(cx))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&received, &latest));
        drop(receiver);
        assert!(!sender.send(old));
    }
}
