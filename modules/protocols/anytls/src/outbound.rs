//! The `anytls` outbound (`protocol/anytls/outbound.go` in sing-box 1.14.4): sessions over TLS
//! that are kept after their stream ends and reused newest first.

use ours_config::dial::DialerContext;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use crate::options::AnyTLSOutboundOptions;
use arc_swap::ArcSwap;
use ours_api::tls::TlsClient;
use ours_api::{BoxFuture, Context, Destination, Metadata, Network, Outbound, PacketConn, Stream};
use ours_uot as uot;
use ours_wire::addr::Variant;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::padding::{Padding, Size};
use crate::session::{Hooks, Session};

/// What the reference uses for an interval or a timeout of five seconds or less.
const DEFAULT_IDLE: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Sessions {
    next: u64,
    /// Each with the shard its tasks run on.
    all: HashMap<u64, (Arc<Session>, Option<usize>)>,
    /// Sessions without a stream, by age: the newest is taken first.
    idle: BTreeMap<u64, Instant>,
}

struct Pool {
    sessions: Mutex<Sessions>,
    /// The scheme the server last sent, shared by every session of this outbound.
    padding: Arc<ArcSwap<Padding>>,
    idle_timeout: Duration,
    min_idle: usize,
    check_interval: Duration,
    cleaning: AtomicBool,
}

impl Pool {
    fn sessions(&self) -> MutexGuard<'_, Sessions> {
        self.sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The newest idle session whose tasks run on `shard`: a stream relayed on another shard
    /// than its session's crosses threads with every frame, which costs more than a new session.
    fn take_idle(&self, shard: Option<usize>) -> Option<Arc<Session>> {
        let mut sessions = self.sessions();
        let sessions = &mut *sessions;
        loop {
            let seq = *sessions
                .idle
                .keys()
                .rev()
                .find(|seq| sessions.all.get(seq).is_some_and(|(_, on)| *on == shard))?;
            sessions.idle.remove(&seq);
            if let Some((session, _)) = sessions.all.get(&seq)
                && !session.is_closed()
            {
                return Some(Arc::clone(session));
            }
        }
    }

    /// Closes what has idled past the timeout, sparing the newest `min_idle`.
    fn clean(&self, now: Instant) {
        let mut expired = Vec::new();
        {
            let mut sessions = self.sessions();
            let sessions = &mut *sessions;
            let mut kept = 0;
            for (&seq, since) in sessions.idle.iter_mut().rev() {
                if now.duration_since(*since) <= self.idle_timeout {
                    kept += 1;
                } else if kept < self.min_idle {
                    *since = now;
                    kept += 1;
                } else if let Some((session, _)) = sessions.all.get(&seq) {
                    expired.push(Arc::clone(session));
                }
            }
        }
        // Closing takes the lock again to forget the session, so it happens outside it.
        expired.iter().for_each(|session| session.close());
    }

    fn start_cleaning(self: &Arc<Self>) {
        if self.cleaning.swap(true, Ordering::AcqRel) {
            return;
        }
        let pool = Arc::downgrade(self);
        let interval = self.check_interval;
        ours_api::task::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(pool) = pool.upgrade() else { return };
                pool.clean(Instant::now());
            }
        });
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // A stream that outlives its outbound keeps its session; nothing else does.
        for (session, _) in self.sessions().all.values() {
            session.close_when_idle();
        }
    }
}

pub struct AnyTlsOutbound {
    tag: String,
    dialer: Arc<dyn ours_api::dial::Dialer>,
    server: Destination,
    tls: Arc<dyn TlsClient>,
    password: [u8; 32],
    client_metadata: String,
    pool: Arc<Pool>,
}

pub fn build(
    tag: &str,
    options: &AnyTLSOutboundOptions,
    blocks: &ours_api::config::Blocks,
    cx: &Context<'_>,
) -> Result<Arc<dyn Outbound>, String> {
    let tls_block = ours_tls_options::block::outbound(blocks, &options.tls)?;
    let tls_options = tls_block
        .filter(|tls| tls.enabled)
        .ok_or("a `tls` block is required")?;
    // The reference refuses it because its lazy connection has no address yet; here the
    // password would ride in the SYN, which the padding of the first packet is there to hide.
    if ours_config::dial::options(blocks).dialer.tcp_fast_open {
        return Err("tcp_fast_open is not supported with anytls outbound".to_string());
    }
    let server = &options.server;
    if server.server.is_empty() {
        return Err("server is required".to_string());
    }
    if server.server_port == 0 {
        return Err("server_port is required".to_string());
    }
    let destination = server.destination();
    let duration = |value: &ours_codec::types::Duration| {
        u64::try_from(value.as_nanos())
            .ok()
            .map(Duration::from_nanos)
            .filter(|&value| value > Duration::from_secs(5))
            .unwrap_or(DEFAULT_IDLE)
    };
    let mut password = [0u8; 32];
    password.copy_from_slice(&Sha256::digest(options.password.as_bytes()));
    Ok(Arc::new(AnyTlsOutbound {
        tag: tag.to_string(),
        dialer: cx.dialer(tag, blocks)?,
        server: destination,
        tls: ours_tls_options::Tls::of(cx.services)?.client(tls_options, &server.server)?,
        password,
        client_metadata: options.client_metadata.clone(),
        pool: Arc::new(Pool {
            sessions: Mutex::default(),
            padding: Arc::new(ArcSwap::from_pointee(Padding::default_scheme())),
            idle_timeout: duration(&options.idle_session_timeout),
            min_idle: usize::try_from(options.min_idle_session).unwrap_or(0),
            check_interval: duration(&options.idle_session_check_interval),
            cleaning: AtomicBool::new(false),
        }),
    }))
}

impl AnyTlsOutbound {
    async fn new_session(&self, metadata: &Metadata) -> io::Result<Arc<Session>> {
        let to_server = metadata.to_server(Network::Tcp, &self.server);
        let stream = self.dialer.stream(&to_server).await?;
        // Over TCP, TLS 1.3 goes on in this crate's own stream rather than rustls's: it seals
        // records in place and sends them in batches.
        let conn = match stream {
            Stream::Tcp(tcp) => self.tls.connect_tcp(tcp, true).await?,
            stream => self.tls.connect(stream).await?,
        };
        let mut conn = match conn {
            Stream::Boxed(conn) => conn,
            conn => Box::new(conn),
        };

        let padding = match self.pool.padding.load().sizes(0).first() {
            Some(&Size::Record(size)) => size.min(usize::from(u16::MAX)),
            _ => 0,
        };
        let mut hello = Vec::with_capacity(32 + 2 + padding);
        hello.extend_from_slice(&self.password);
        hello.extend_from_slice(&(padding as u16).to_be_bytes());
        hello.resize(hello.len() + padding, 0);
        conn.write_all(&hello).await?;
        conn.flush().await?;

        let seq = {
            let mut sessions = self.pool.sessions();
            sessions.next += 1;
            sessions.next
        };
        let (closing, ending): (Weak<Pool>, Weak<Pool>) =
            (Arc::downgrade(&self.pool), Arc::downgrade(&self.pool));
        let hooks = Hooks {
            on_close: Some(Box::new(move || {
                if let Some(pool) = closing.upgrade() {
                    let mut sessions = pool.sessions();
                    sessions.idle.remove(&seq);
                    sessions.all.remove(&seq);
                }
            })),
            on_stream_end: Some(Box::new(move || {
                if let Some(pool) = ending.upgrade() {
                    let mut sessions = pool.sessions();
                    if sessions.all.contains_key(&seq) {
                        sessions.idle.insert(seq, Instant::now());
                    }
                }
            })),
        };
        let session = Arc::new(Session::client(conn, Arc::clone(&self.pool.padding), hooks));
        self.pool
            .sessions()
            .all
            .insert(seq, (Arc::clone(&session), ours_runtime::balance::here()));
        if session.is_closed() {
            self.pool.sessions().all.remove(&seq);
        }
        self.pool.start_cleaning();
        Ok(session)
    }

    /// A stream to `destination` with `after` written behind the address.
    async fn open(
        &self,
        metadata: &Metadata,
        destination: &Destination,
        after: &[u8],
    ) -> io::Result<crate::session::Stream> {
        let mut first = Vec::new();
        destination.write(Variant::SING, &mut first)?;
        first.extend_from_slice(after);
        let shard = ours_runtime::balance::here();
        while let Some(session) = self.pool.take_idle(shard) {
            match session.open(&first, &self.client_metadata) {
                Ok(stream) => return Ok(stream),
                Err(_) => session.close(),
            }
        }
        let session = self.new_session(metadata).await.map_err(|error| {
            io::Error::new(error.kind(), format!("failed to create session: {error}"))
        })?;
        session
            .open(&first, &self.client_metadata)
            .inspect_err(|_| session.close())
    }
}

impl Outbound for AnyTlsOutbound {
    fn server(&self) -> Option<&Destination> {
        Some(&self.server)
    }

    fn kind(&self) -> &'static str {
        "anytls"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async move {
            Ok(Stream::Spliced(Box::new(
                self.open(metadata, &metadata.destination, &[]).await?,
            )))
        })
    }

    fn connect_packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async move {
            let magic = Destination::Domain(Arc::from(uot::MAGIC_V2), 0);
            let stream = self
                .open(metadata, &magic, &uot::request(&metadata.destination)?)
                .await?;
            Ok(
                Box::new(uot::PacketStream::new(Stream::Spliced(Box::new(stream))))
                    as Box<dyn PacketConn>,
            )
        })
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        Some(self.dialer.host_cell())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_idle_session_is_taken_on_its_shard_only() {
        let pool = Pool {
            sessions: Mutex::default(),
            padding: Arc::new(ArcSwap::from_pointee(Padding::default_scheme())),
            idle_timeout: DEFAULT_IDLE,
            min_idle: 0,
            check_interval: DEFAULT_IDLE,
            cleaning: AtomicBool::new(false),
        };
        let mut peers = Vec::new();
        for (seq, shard) in [(1, Some(0)), (2, Some(1)), (3, Some(0))] {
            let (near, far) = tokio::io::duplex(1024);
            peers.push(far);
            let session =
                Session::client(Box::new(near), Arc::clone(&pool.padding), Hooks::default());
            let mut sessions = pool.sessions();
            sessions.all.insert(seq, (Arc::new(session), shard));
            sessions.idle.insert(seq, Instant::now());
        }
        let taken = |shard| {
            let session = pool.take_idle(shard)?;
            let sessions = pool.sessions();
            sessions
                .all
                .iter()
                .find(|(_, (other, _))| Arc::ptr_eq(other, &session))
                .map(|(&seq, _)| seq)
        };
        assert_eq!(taken(Some(0)), Some(3));
        assert_eq!(taken(Some(1)), Some(2));
        assert_eq!(taken(Some(1)), None);
        assert_eq!(taken(None), None);
        assert_eq!(taken(Some(0)), Some(1));
    }
}
