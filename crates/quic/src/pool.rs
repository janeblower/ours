//! The connections of a client outbound: dialed on demand, kept while alive, a stream taking
//! the least busy.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use ours_api::lock;
use quinn::Connection;

use crate::{CONNECTIONS_PER_THREAD, Held, Load};

/// A connection of a [`Pool`], with what a protocol keeps beside it.
pub trait Pooled: Send + Sync + 'static {
    fn connection(&self) -> &Connection;
    fn load(&self) -> &Load;
}

struct Slot<S> {
    session: Option<Arc<S>>,
    /// When the last dial ended in failure, and how: those who waited for it share it.
    failed: Option<(Instant, io::ErrorKind, String)>,
}

impl<S> Default for Slot<S> {
    fn default() -> Self {
        Slot {
            session: None,
            failed: None,
        }
    }
}

/// A slot's connection is dialed under the slot's own lock, so a dial holds back only those
/// who wait for that connection, and they get its outcome rather than dialing in turn.
type Slots<S> = Mutex<HashMap<(Option<ThreadId>, usize), Arc<tokio::sync::Mutex<Slot<S>>>>>;

pub struct Pool<S> {
    slots: Slots<S>,
    per_thread: bool,
    timeout: Duration,
}

impl<S: Pooled> Pool<S> {
    /// [`CONNECTIONS_PER_THREAD`] connections per runtime thread: quinn drives a connection on
    /// the thread that opened it, so a single shared one caps every stream at one core.
    pub fn per_thread(timeout: Duration) -> Pool<S> {
        Pool {
            slots: Mutex::default(),
            per_thread: true,
            timeout,
        }
    }

    /// One connection every stream shares.
    pub fn shared(timeout: Duration) -> Pool<S> {
        Pool {
            slots: Mutex::default(),
            per_thread: false,
            timeout,
        }
    }

    /// The connection with the fewest streams, dialed with `connect` (within the pool's
    /// timeout) if it is not alive, with a stream counted on it.
    pub async fn get(
        &self,
        connect: impl Future<Output = io::Result<S>>,
    ) -> io::Result<(Arc<S>, Held)> {
        let slot = self.pick();
        let asked = Instant::now();
        let mut slot = slot.lock().await;
        if let Some(session) = slot.session.as_ref().filter(|session| alive(session)) {
            return Ok((Arc::clone(session), session.load().hold()));
        }
        if let Some((at, kind, error)) = &slot.failed
            && *at >= asked
        {
            return Err(io::Error::new(*kind, error.clone()));
        }
        slot.session = None;
        let dialed = match tokio::time::timeout(self.timeout, connect).await {
            Ok(dialed) => dialed,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "QUIC handshake: timed out",
            )),
        };
        match dialed {
            Ok(session) => {
                let session = Arc::new(session);
                slot.session = Some(Arc::clone(&session));
                slot.failed = None;
                let held = session.load().hold();
                Ok((session, held))
            }
            Err(error) => {
                slot.failed = Some((Instant::now(), error.kind(), error.to_string()));
                Err(error)
            }
        }
    }

    /// An idle connection that is alive comes first: one to dial costs a handshake.
    fn pick(&self) -> Arc<tokio::sync::Mutex<Slot<S>>> {
        let (thread, count) = match self.per_thread {
            true => (Some(std::thread::current().id()), CONNECTIONS_PER_THREAD),
            false => (None, 1),
        };
        let mut slots = lock(&self.slots);
        let index = (0..count)
            .min_by_key(|&index| {
                // A slot being dialed counts as one to dial.
                let alive = slots
                    .get(&(thread, index))
                    .and_then(|slot| slot.try_lock().ok())
                    .and_then(|slot| slot.session.clone())
                    .filter(|session| alive(session));
                alive.map_or((0, true), |session| (session.load().streams(), false))
            })
            .unwrap_or(0);
        Arc::clone(slots.entry((thread, index)).or_default())
    }
}

fn alive<S: Pooled>(session: &Arc<S>) -> bool {
    session.connection().close_reason().is_none()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A connection no dial gives.
    struct Never;

    impl Pooled for Never {
        fn connection(&self) -> &Connection {
            unreachable!()
        }

        fn load(&self) -> &Load {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn those_who_wait_for_a_dial_share_its_failure() {
        let pool = Pool::<Never>::shared(Duration::from_secs(5));
        let dials = AtomicUsize::new(0);
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let refused = || io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
        let (first, second, ()) = tokio::join!(
            pool.get(async {
                dials.fetch_add(1, Ordering::Relaxed);
                let _ = released.await;
                Err(refused())
            }),
            pool.get(async {
                dials.fetch_add(1, Ordering::Relaxed);
                Err(refused())
            }),
            async {
                tokio::task::yield_now().await;
                let _ = release.send(());
            }
        );
        let kind = |result: io::Result<_>| result.err().map(|error| error.kind());
        assert_eq!(kind(first), Some(io::ErrorKind::ConnectionRefused));
        assert_eq!(kind(second), Some(io::ErrorKind::ConnectionRefused));
        assert_eq!(dials.load(Ordering::Relaxed), 1, "the waiter dialed again");
    }
}
