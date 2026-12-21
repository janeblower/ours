//! The connections of a client outbound: dialed on demand, kept while alive, a stream taking
//! the least busy.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::thread::ThreadId;
use std::time::Duration;

use quinn::Connection;

use crate::{CONNECTIONS_PER_THREAD, Held, Load};

/// A connection of a [`Pool`], with what a protocol keeps beside it.
pub trait Pooled: Send + Sync + 'static {
    fn connection(&self) -> &Connection;
    fn load(&self) -> &Load;
}

/// Connections by runtime thread, when there are some for each, and slot.
type Slots<S> = HashMap<(Option<ThreadId>, usize), Arc<S>>;

pub struct Pool<S> {
    sessions: tokio::sync::Mutex<Slots<S>>,
    per_thread: bool,
    timeout: Duration,
}

impl<S: Pooled> Pool<S> {
    /// [`CONNECTIONS_PER_THREAD`] connections per runtime thread: quinn drives a connection on
    /// the thread that opened it, so a single shared one caps every stream at one core.
    pub fn per_thread(timeout: Duration) -> Pool<S> {
        Pool {
            sessions: tokio::sync::Mutex::default(),
            per_thread: true,
            timeout,
        }
    }

    /// One connection every stream shares.
    pub fn shared(timeout: Duration) -> Pool<S> {
        Pool {
            sessions: tokio::sync::Mutex::default(),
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
        let (thread, count) = match self.per_thread {
            true => (Some(std::thread::current().id()), CONNECTIONS_PER_THREAD),
            false => (None, 1),
        };
        let mut sessions = self.sessions.lock().await;
        let alive = |slot: usize| {
            sessions
                .get(&(thread, slot))
                .filter(|session| session.connection().close_reason().is_none())
        };
        // A connection to dial costs a handshake, so an idle one that is alive comes first.
        let slot = (0..count)
            .min_by_key(|&slot| {
                alive(slot).map_or((0, true), |session| (session.load().streams(), false))
            })
            .unwrap_or(0);
        if let Some(session) = alive(slot) {
            return Ok((Arc::clone(session), session.load().hold()));
        }
        sessions.remove(&(thread, slot));
        let session = Arc::new(
            tokio::time::timeout(self.timeout, connect)
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "QUIC handshake: timed out")
                })??,
        );
        sessions.insert((thread, slot), Arc::clone(&session));
        let held = session.load().hold();
        Ok((session, held))
    }
}
