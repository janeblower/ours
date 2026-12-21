//! Where an inbound runs and the sockets a reload hands from one inbound to its successor.

use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::component::ComponentId;

/// Where an inbound is being started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardInfo {
    pub index: usize,
    pub count: usize,
    /// The CPU the shard runs on; `None` when it is not pinned.
    pub cpu: Option<usize>,
    /// Whether the inbound takes its address over itself: so except while a reload starts it in
    /// place of a running one, which hands this shard's sockets over instead.
    pub owned: bool,
}

impl ShardInfo {
    pub fn owned(mut self) -> Self {
        self.owned = true;
        self
    }

    pub fn handed(mut self) -> Self {
        self.owned = false;
        self
    }
}

/// Sockets an inbound kept open for the one that takes them over: a reload starts the successor on
/// them before the inbound holding them lets go, since closing every listener and binding again
/// would refuse connections in between and lose packets already queued.
pub struct Handover {
    planes: Vec<Arc<Plane>>,
    /// A handover that never receives anything, for the inbounds started without a runtime.
    fallback: Arc<Plane>,
}

impl Handover {
    pub fn new(shards: usize) -> Arc<Self> {
        Arc::new(Handover {
            planes: (0..shards).map(|_| Plane::new()).collect(),
            fallback: Plane::new(),
        })
    }

    /// Where the sockets for `shard` are kept, if no plane was made for it.
    pub fn plane(&self, shard: usize) -> &Arc<Plane> {
        self.planes.get(shard).unwrap_or(&self.fallback)
    }

    pub fn shards(&self) -> &[Arc<Plane>] {
        &self.planes
    }

    /// Drops what `id` kept on every shard.
    pub fn release(&self, id: &ComponentId) {
        for plane in &self.planes {
            plane.release(id);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.planes.iter().all(|plane| plane.is_empty())
    }
}

/// The sockets one inbound of one shard keeps open: the TCP listening socket and the socket it
/// receives packets on, either of which it may not have.
#[derive(Debug, Default)]
pub struct Sockets {
    pub tcp: Option<OwnedFd>,
    pub udp: Option<OwnedFd>,
}

/// The sockets kept for one shard, by inbound.
#[derive(Default)]
pub struct Plane {
    kept: Mutex<Vec<(ComponentId, Sockets)>>,
}

impl Plane {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Keeps the sockets of `id` in place of what it kept before.
    pub fn keep(&self, id: ComponentId, sockets: Sockets) {
        let mut kept = lock(&self.kept);
        match kept.iter_mut().find(|(known, _)| *known == id) {
            Some((_, held)) => *held = sockets,
            None => kept.push((id, sockets)),
        }
    }

    /// The port of the sockets `id` kept.
    pub fn port(&self, id: &ComponentId) -> Option<u16> {
        let kept = lock(&self.kept);
        let (_, sockets) = kept.iter().find(|(known, _)| known == id)?;
        sockets
            .tcp
            .as_ref()
            .or(sockets.udp.as_ref())
            .and_then(ours_net_sys::bound_port)
    }

    /// The sockets `id` kept, taken out: what is taken over belongs to the inbound that took it.
    pub fn take(&self, id: &ComponentId) -> Option<Sockets> {
        let mut kept = lock(&self.kept);
        let index = kept.iter().position(|(known, _)| known == id)?;
        Some(kept.swap_remove(index).1)
    }

    /// Drops what `id` kept, when the inbound holding it closes for good.
    pub fn release(&self, id: &ComponentId) {
        lock(&self.kept).retain(|(known, _)| known != id);
    }

    pub fn len(&self) -> usize {
        lock(&self.kept).len()
    }

    pub fn is_empty(&self) -> bool {
        lock(&self.kept).is_empty()
    }
}

/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Read-locks `lock`, taking the data of a holder that panicked.
pub fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

/// Write-locks `lock`, taking the data of a holder that panicked.
pub fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}
