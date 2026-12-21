//! HTTP/2 connections kept for later requests (`common/httpclient` in sing-box 1.14.4): one
//! connection to the server at a time, driven by a task of its own, reused until the server says
//! `GOAWAY`, the connection breaks, or it sits idle past `idle_timeout`.
//!
//! Keep-alive follows x/net's `http2.Transport` as sing-box configures it: a PING goes out after
//! `keep_alive_period` without reading anything, and the connection is closed if the pong does
//! not come back within `idle_timeout` (`PingTimeout`). Without `keep_alive_period` x/net never
//! pings, so a connection whose path died silently takes every request until TCP gives up, for
//! minutes; here a PING then goes out once a request has waited [`UNANSWERED`] with nothing read.
//! Closing an idle connection is this crate's own addition — x/net never does it — but it is what
//! keeps an abandoned pool from holding a socket.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use ours_h2::client::SendRequest;
use ours_h2::{Fields, Reason};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;

use crate::error::Error;

/// How long an idle connection waits for the next request before it is closed. x/net has no such
/// timer, so this is a divergence; sing-box leaves the field unset and this value stands in for
/// the one Go's `http.Transport` would have used.
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// x/net's default `PingTimeout` when the options name neither `idle_timeout` nor a pong deadline.
const DEFAULT_PING_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a request waits with nothing read on its connection before a PING checks the
/// connection, when the options name no `keep_alive_period`.
pub const UNANSWERED: Duration = Duration::from_secs(15);

/// When the connection last read anything, and since when a request has waited without it.
#[derive(Clone, Copy, Debug)]
struct Reads {
    last: tokio::time::Instant,
    unanswered: Option<tokio::time::Instant>,
}

impl Reads {
    /// When the keep-alive task pings next: `period` after the last read with a period set, else
    /// [`UNANSWERED`] after a request found nothing coming; `None` while there is nothing to wait
    /// for.
    fn due(&self, period: Option<Duration>) -> Option<tokio::time::Instant> {
        match period {
            Some(period) => Some(self.last + period),
            None => self.unanswered.map(|since| since + UNANSWERED),
        }
    }
}

type SharedReads = Arc<Mutex<Reads>>;

fn reads(shared: &SharedReads) -> std::sync::MutexGuard<'_, Reads> {
    shared
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One HTTP/2 connection and what keeps it running.
pub struct Conn {
    /// Hands out requests, cloned for each one; emptied once the connection closes.
    sender: Mutex<Option<SendRequest>>,
    /// The error code of the server's GOAWAY, kept once the sender is gone.
    goaway: Mutex<Option<Reason>>,
    /// Streams that have not ended.
    streams: AtomicUsize,
    /// A counter bumped whenever a stream ends or a request goes out, and when the connection
    /// stops taking requests. A watch rather than a `Notify` because both the idle task and the
    /// keep-alive task wait on it, and `Notify::notify_one` would wake only one of them.
    events: watch::Sender<u64>,
    /// Guards the stream count against closing: a slot is only handed out while the connection is
    /// open, so the idle task cannot close a connection between a request taking it and using it.
    gate: Mutex<()>,
    closed: AtomicBool,
    /// Bounds the streams this client opens, from `max_concurrent_streams`; none when unset.
    streams_allowed: Option<Arc<Semaphore>>,
    /// How long the connection may sit without a stream.
    idle: Duration,
    /// The task driving the connection, ended when the connection closes before the server
    /// does.
    task: Mutex<Option<JoinHandle<()>>>,
    reads: SharedReads,
}

impl Conn {
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn sender(&self) -> Result<SendRequest, Error> {
        self.sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .ok_or_else(closed)
    }

    /// Waits until the server's `MAX_CONCURRENT_STREAMS` allows another stream.
    pub async fn ready(&self) -> Result<(), Error> {
        let sender = self.sender()?;
        std::future::poll_fn(|cx| sender.poll_ready(cx))
            .await
            .map_err(|error| self.error(error))
    }

    /// Opens a stream whose head is `request`; a body follows through the returned stream.
    pub fn send(
        &self,
        request: &Fields,
        end_of_stream: bool,
    ) -> Result<(ours_h2::ResponseFuture, ours_h2::Stream), Error> {
        reads(&self.reads)
            .unanswered
            .get_or_insert_with(tokio::time::Instant::now);
        self.events.send_modify(|events| *events += 1);
        self.sender()?
            .send_request(request, end_of_stream)
            .map_err(|error| self.error(error))
    }

    fn goaway_reason(&self) -> Option<Reason> {
        let sender = self
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .and_then(SendRequest::goaway_reason);
        sender.or(*self
            .goaway
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()))
    }

    /// What a failure on this connection means to the caller: a server that sent GOAWAY with
    /// HTTP_1_1_REQUIRED does not speak HTTP/2 for it.
    pub fn error(&self, error: ours_h2::Error) -> Error {
        if self.goaway_reason() == Some(Reason::HTTP_1_1_REQUIRED) {
            return Error::VersionUnsupported("server requires HTTP/1.1".to_string());
        }
        Error::from(error)
    }

    /// Counts a stream as open until the returned slot is dropped, unless the connection closed
    /// first: a request that loses the race opens another connection instead of using a dead one.
    pub fn try_slot(self: &Arc<Self>) -> Option<Slot> {
        let _gate = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.is_closed() {
            return None;
        }
        self.streams.fetch_add(1, Ordering::AcqRel);
        Some(Slot {
            conn: Arc::clone(self),
            _permit: None,
        })
    }

    /// Waits for one of `max_concurrent_streams` slots, so the client does not open more streams
    /// at the server than it was asked to.
    pub async fn limit(&self, slot: &mut Slot) -> Result<(), Error> {
        let Some(allowed) = self.streams_allowed.as_ref() else {
            return Ok(());
        };
        slot._permit = Some(
            Arc::clone(allowed)
                .acquire_owned()
                .await
                .map_err(|_| closed())?,
        );
        Ok(())
    }

    /// Stops new requests without cutting the streams still open: the connection task ends once
    /// they do, and the socket with it. A client sends no `GOAWAY` here, so this is as close to
    /// one as it gets: no new streams, and the socket closes when the last one ends.
    fn retire(self: &Arc<Self>) {
        {
            let _gate = self
                .gate
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.closed.store(true, Ordering::Release);
            self.sender
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            self.close_streams();
        }
        // Out of the gate: waking a waiter must not run its continuation under the lock.
        self.events.send_modify(|events| *events += 1);
        if self.streams.load(Ordering::Acquire) == 0 {
            self.abort_task();
            return;
        }
        let conn = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                // Subscribed before the count is read: a stream ending in between changes the
                // watched value, so the wait returns at once rather than parking forever.
                let mut events = conn.events.subscribe();
                if conn.streams.load(Ordering::Acquire) == 0 {
                    conn.abort_task();
                    return;
                }
                if events.changed().await.is_err() {
                    return;
                }
            }
        });
    }

    /// Closes the connection only if no stream is open, under the gate [`Conn::try_slot`] takes:
    /// a request that took the connection first is not cut.
    fn close_if_idle(&self) -> bool {
        let _gate = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.closed.load(Ordering::Acquire) || self.streams.load(Ordering::Acquire) != 0 {
            return false;
        }
        self.closed.store(true, Ordering::Release);
        self.sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        self.close_streams();
        self.abort_task();
        true
    }

    /// Closes the connection, cutting the streams still open.
    fn close(&self) {
        let _gate = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.closed.store(true, Ordering::Release);
        self.sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        self.close_streams();
        self.abort_task();
    }

    /// Wakes any request waiting for a `max_concurrent_streams` reservation, so it fails rather
    /// than waits on a connection that will not take it.
    fn close_streams(&self) {
        if let Some(allowed) = self.streams_allowed.as_ref() {
            allowed.close();
        }
    }

    fn abort_task(&self) {
        let task = self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(task) = task {
            task.abort();
        }
    }
}

fn closed() -> Error {
    Error::Failed("HTTP/2 connection is closed".to_string())
}

/// One open stream of a connection, and the `max_concurrent_streams` reservation it holds.
pub struct Slot {
    conn: Arc<Conn>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if self.conn.streams.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.conn.events.send_modify(|events| *events += 1);
        }
    }
}

/// Opens a stream to the server and secures it, offering `h2`.
pub type Dial = Arc<dyn Fn() -> crate::BoxFuture<Result<crate::Secured, Error>> + Send + Sync>;

/// How a pool's connections are set up, as the client's options say. A setting the options
/// got wrong fails each connection, not the client.
#[derive(Clone, Debug)]
pub struct Settings {
    pub windows: Result<(Option<u32>, Option<u32>), String>,
    pub max_concurrent_streams: Result<Option<u32>, String>,
    pub keep_alive_period: Option<Duration>,
    pub idle_timeout: Option<Duration>,
}

/// The one HTTP/2 connection of a client to a server.
pub struct Pool {
    current: Mutex<Option<Arc<Conn>>>,
    /// Serialises the first dial: concurrent requests share one connection rather than each
    /// opening and closing its own, as `http2Access` does in sing-box.
    dialing: tokio::sync::Mutex<()>,
    dial: Dial,
    settings: Settings,
}

impl Pool {
    pub fn new(settings: Settings, dial: Dial) -> Pool {
        Pool {
            current: Mutex::new(None),
            dialing: tokio::sync::Mutex::new(()),
            dial,
            settings,
        }
    }

    /// The connection and a stream slot on it, opening a connection if there is none.
    pub async fn acquire(&self) -> Result<(Arc<Conn>, Slot), Error> {
        if let Some(pair) = self.take_existing() {
            return Ok(pair);
        }
        let _dialing = self.dialing.lock().await;
        if let Some(pair) = self.take_existing() {
            return Ok(pair);
        }
        let conn = self.connect().await?;
        let existing = {
            let mut current = self
                .current
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match current.as_ref().filter(|existing| !existing.is_closed()) {
                // Another request opened one first; use that one and let this go.
                Some(existing) => Some(Arc::clone(existing)),
                None => {
                    if let Some(old) = current.replace(Arc::clone(&conn)) {
                        old.retire();
                    }
                    None
                }
            }
        };
        self.slot_on(existing.unwrap_or(conn)).await
    }

    /// A slot on `conn`, waiting for its `max_concurrent_streams` reservation if the connection
    /// has its own limit, and failing if it closes first.
    async fn slot_on(&self, conn: Arc<Conn>) -> Result<(Arc<Conn>, Slot), Error> {
        let Some(mut slot) = conn.try_slot() else {
            return Err(closed());
        };
        conn.limit(&mut slot).await?;
        Ok((conn, slot))
    }

    fn take_existing(&self) -> Option<(Arc<Conn>, Slot)> {
        let mut current = self
            .current
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let conn = current.as_ref()?;
        if conn.is_closed() {
            current.take();
            return None;
        }
        let slot = conn.try_slot()?;
        Some((Arc::clone(conn), slot))
    }

    /// Opens a connection: the dialer's stream, with `h2` negotiated, then the HTTP/2 handshake.
    async fn connect(&self) -> Result<Arc<Conn>, Error> {
        let connected = (self.dial)().await?;
        if connected.alpn.as_deref() != Some(b"h2") {
            return Err(Error::VersionUnsupported(
                "server does not speak HTTP/2".to_string(),
            ));
        }
        let (stream_window, connection_window) = self.settings.windows.clone()?;
        let max_streams = self.settings.max_concurrent_streams.clone()?;
        let mut config = ours_h2::Config::default();
        if let Some(window) = stream_window {
            config.stream_window = window;
        }
        if let Some(window) = connection_window {
            config.connection_window = window;
        }
        if let Some(max) = max_streams {
            config.max_concurrent_streams = max;
        }
        let read = Arc::new(Mutex::new(Reads {
            last: tokio::time::Instant::now(),
            unanswered: None,
        }));
        let (sender, connection) = ours_h2::client::handshake(
            H2Io {
                io: connected.io,
                reads: Arc::clone(&read),
            },
            config,
        );
        let keep_alive = self.settings.keep_alive_period;
        let ping_timeout = self.settings.idle_timeout.unwrap_or(DEFAULT_PING_TIMEOUT);
        let conn = Arc::new(Conn {
            sender: Mutex::new(Some(sender)),
            goaway: Mutex::new(None),
            streams: AtomicUsize::new(0),
            events: watch::channel(0).0,
            gate: Mutex::new(()),
            closed: AtomicBool::new(false),
            streams_allowed: max_streams.map(|max| Arc::new(Semaphore::new(max as usize))),
            idle: self.settings.idle_timeout.unwrap_or(DEFAULT_IDLE_TIMEOUT),
            task: Mutex::new(None),
            reads: read,
        });
        start_keep_alive(Arc::downgrade(&conn), keep_alive, ping_timeout);
        let driven = Arc::downgrade(&conn);
        let task = tokio::spawn(async move {
            let _outcome = connection.await;
            if let Some(conn) = driven.upgrade() {
                let reason = conn.goaway_reason();
                *conn
                    .goaway
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = reason;
                conn.close();
            }
        });
        *conn
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(task);
        start_idle(Arc::downgrade(&conn));
        Ok(conn)
    }

    /// Whether the pool's connection closed, so the client may drop its entry. A pool that has
    /// not dialled yet is not closed.
    pub fn is_closed(&self) -> bool {
        self.current
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|conn| conn.is_closed())
    }

    /// Forgets the connection without cutting it: its streams, if any, read on to their end.
    pub fn retire(&self) {
        let conn = self
            .current
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(conn) = conn {
            conn.retire();
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // A response body still reading from a connection keeps it alive through its own handle;
        // the pool only stops handing the connection out.
        if let Some(conn) = self
            .current
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            conn.retire();
        }
    }
}

/// Pings when [`Reads::due`] says so, and closes the connection when no pong comes back within
/// `ping_timeout` (`ReadIdleTimeout`/`PingTimeout` in x/net).
fn start_keep_alive(conn: Weak<Conn>, period: Option<Duration>, ping_timeout: Duration) {
    tokio::spawn(async move {
        loop {
            let Some(current) = conn.upgrade() else {
                return;
            };
            let mut events = current.events.subscribe();
            let due = reads(&current.reads).due(period);
            drop(current);
            match due {
                // A request that starts wakes the wait.
                None => {
                    if events.changed().await.is_err() {
                        return;
                    }
                    continue;
                }
                Some(due) if due > tokio::time::Instant::now() => {
                    tokio::time::sleep_until(due).await;
                    continue;
                }
                Some(_) => {}
            }
            let Some(current) = conn.upgrade() else {
                return;
            };
            let Ok(sender) = current.sender() else {
                return;
            };
            match tokio::time::timeout(
                ping_timeout,
                std::future::poll_fn(|cx| sender.poll_ping(cx)),
            )
            .await
            {
                // The pong was read, which moved `due` on.
                Ok(Ok(_)) => {}
                _ => {
                    current.close();
                    return;
                }
            }
        }
    });
}

/// Closes the connection once it has had no stream for its idle time. A connection with streams
/// waits for them to end, and counts the time again from the last one: a long download is not
/// cut for being quiet in the direction that counts.
fn start_idle(conn: Weak<Conn>) {
    tokio::spawn(async move {
        loop {
            let Some(current) = conn.upgrade() else {
                return;
            };
            if current.is_closed() {
                return;
            }
            let idle = current.idle;
            // Subscribed before the count is read, so a stream that ends between the two bumps
            // the counter and the wait returns at once rather than parking forever.
            let mut events = current.events.subscribe();
            if current.streams.load(Ordering::Acquire) > 0 {
                if events.changed().await.is_err() {
                    return;
                }
                continue;
            }
            if tokio::time::timeout(idle, events.changed()).await.is_ok() {
                continue;
            }
            if current.close_if_idle() {
                return;
            }
        }
    });
}

/// The secured stream as ours-h2 takes it, noting when it reads.
struct H2Io {
    io: Box<dyn crate::Io>,
    reads: SharedReads,
}

impl tokio::io::AsyncRead for H2Io {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut this.io).poll_read(cx, buf);
        if buf.filled().len() > before {
            let mut reads = reads(&this.reads);
            reads.last = tokio::time::Instant::now();
            reads.unanswered = None;
        }
        result
    }
}

impl tokio::io::AsyncWrite for H2Io {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_write(cx, data)
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

impl ours_h2::Io for H2Io {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ping_is_due_by_reads() {
        let now = tokio::time::Instant::now();
        let second = Duration::from_secs(1);
        let idle = Reads {
            last: now,
            unanswered: None,
        };
        assert_eq!(idle.due(None), None, "nothing waits: no ping by default");
        assert_eq!(idle.due(Some(second)), Some(now + second));
        let waiting = Reads {
            last: now,
            unanswered: Some(now + second),
        };
        assert_eq!(waiting.due(None), Some(now + second + UNANSWERED));
        assert_eq!(waiting.due(Some(second)), Some(now + second));
    }
}
