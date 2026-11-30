//! Xray's mux client (`common/mux/client.go`): TCP streams and UDP flows as sessions of mux.cool
//! connections the outbound opens to `v1.mux.cool`.
//!
//! A connection takes new sessions while fewer than `concurrency` are open and it has carried
//! fewer than 128 in all; past that the next connection opens. One with no session closes after
//! 16 seconds idle, as Xray's worker does.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use ours_api::{Destination, PacketConn};
use ours_bufpool::{Buf, packet_buf};
use ours_wire::cool::{
    NETWORK_TCP, NETWORK_UDP, OPTION_DATA, OPTION_ERROR, STATUS_END, STATUS_KEEP, STATUS_NEW,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};

use crate::cool::{Frame, frame_header};

/// Sessions a connection carries over its life (`MaxConnection` of Xray's outbound handler).
const MAX_SESSIONS: usize = 128;
const IDLE_CHECK: Duration = Duration::from_secs(16);
/// Data in one frame, as Xray splits a stream.
const MAX_DATA: usize = 8 * 1024;
/// A UDP packet at most: `buf.Size` of Xray.
const MAX_PACKET: usize = 8192;
/// Packets of one flow waiting for the connection; past it a packet is dropped.
const UDP_QUEUE: usize = 256 * 1024;
/// Frames from the server waiting for a session to read them.
const SESSION_QUEUE: usize = 64;

/// The port Xray's client names `v1.mux.cool` with.
pub const PORT: u16 = 9527;

/// The `mux: {xray: …}` block of an outbound.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
pub struct XrayConfig {
    /// Sessions on one connection; negative keeps TCP off mux.cool. 0 means 8, as in Xray.
    pub concurrency: i64,
    /// The same for UDP flows; negative keeps them off. 0 means 16.
    pub xudp_concurrency: i64,
    /// UDP to port 443: `reject` (Xray's default, so QUIC falls back to TCP), `allow` or `skip`
    /// (sent without mux.cool).
    pub xudp_proxy_udp_443: String,
}

/// What the block asks for, checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XrayOptions {
    pub tcp: Option<usize>,
    pub udp: Option<usize>,
    pub udp_443: Udp443,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Udp443 {
    Reject,
    Allow,
    Skip,
}

impl XrayConfig {
    pub fn options(&self) -> Result<XrayOptions, String> {
        let limit = |value: i64, default: usize, name: &str| match value {
            0 => Ok(Some(default)),
            1..=1024 => Ok(Some(value as usize)),
            value if value < 0 => Ok(None),
            _ => Err(format!("mux: {name} over 1024")),
        };
        let udp_443 = match self.xudp_proxy_udp_443.as_str() {
            "" | "reject" => Udp443::Reject,
            "allow" => Udp443::Allow,
            "skip" => Udp443::Skip,
            other => return Err(format!("mux: unknown xudp_proxy_udp_443: {other}")),
        };
        Ok(XrayOptions {
            tcp: limit(self.concurrency, 8, "concurrency")?,
            udp: limit(self.xudp_concurrency, 16, "xudp_concurrency")?,
            udp_443,
        })
    }
}

/// Opens the connection a worker runs over: a stream to `v1.mux.cool` through the outbound.
pub type Dialer = crate::client::Dialer;

/// Connections to the server, each with its sessions.
pub struct Pool {
    dial: Dialer,
    concurrency: usize,
    workers: Mutex<Vec<Arc<Worker>>>,
    opening: tokio::sync::Mutex<()>,
}

struct Frame0 {
    bytes: Vec<u8>,
    written: Option<oneshot::Sender<io::Result<()>>>,
    queued: Option<(Arc<AtomicUsize>, usize)>,
}

struct Inbox {
    data: mpsc::Sender<(Vec<u8>, Option<Destination>)>,
    end: oneshot::Sender<bool>,
}

struct Worker {
    output: mpsc::UnboundedSender<Frame0>,
    sessions: Mutex<HashMap<u16, Inbox>>,
    /// Sessions opened so far; the id of the next is one past it.
    opened: AtomicUsize,
    closed: AtomicBool,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Worker {
    fn full(&self, concurrency: usize) -> bool {
        self.closed.load(Ordering::SeqCst)
            || self.opened.load(Ordering::SeqCst) >= MAX_SESSIONS
            || self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len()
                >= concurrency
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        for task in self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
        {
            task.abort();
        }
    }

    fn send(
        &self,
        bytes: Vec<u8>,
        written: Option<oneshot::Sender<io::Result<()>>>,
        queued: Option<(Arc<AtomicUsize>, usize)>,
    ) -> io::Result<()> {
        self.output
            .send(Frame0 {
                bytes,
                written,
                queued,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mux: connection closed"))
    }

    /// Ends a session: tells the server, unless it ended it first.
    fn end(&self, id: u16, error: bool) {
        if self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id)
            .is_some()
        {
            let mut frame = Vec::with_capacity(6);
            frame_header(
                &mut frame,
                id,
                STATUS_END,
                if error { OPTION_ERROR } else { 0 },
                None,
            )
            .expect("no address");
            let _ = self.send(frame, None, None);
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        for worker in self
            .workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
        {
            worker.close();
        }
    }
}

impl Pool {
    pub fn new(dial: Dialer, concurrency: usize) -> Arc<Pool> {
        Arc::new(Pool {
            dial,
            concurrency,
            workers: Mutex::new(Vec::new()),
            opening: tokio::sync::Mutex::new(()),
        })
    }

    pub async fn connect(&self, destination: Destination) -> io::Result<Session> {
        self.open(NETWORK_TCP, destination).await
    }

    pub async fn connect_packet(&self, destination: Destination) -> io::Result<PacketSession> {
        let session = self.open(NETWORK_UDP, destination.clone()).await?;
        Ok(PacketSession {
            session,
            queued: Arc::new(AtomicUsize::new(0)),
            destination,
        })
    }

    async fn open(&self, network: u8, destination: Destination) -> io::Result<Session> {
        let _opening = self.opening.lock().await;
        let worker = {
            let mut workers = self
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            workers.retain(|worker| !worker.closed.load(Ordering::SeqCst));
            workers
                .iter()
                .find(|worker| !worker.full(self.concurrency))
                .cloned()
        };
        let worker = match worker {
            Some(worker) => worker,
            None => {
                let worker = start((self.dial)().await?);
                self.workers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(Arc::clone(&worker));
                worker
            }
        };
        let id = (worker.opened.fetch_add(1, Ordering::SeqCst) + 1) as u16;
        let (data, input) = mpsc::channel(SESSION_QUEUE);
        let (end, remote_end) = oneshot::channel();
        worker
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, Inbox { data, end });
        Ok(Session {
            worker,
            id,
            network,
            destination,
            opened: false,
            input,
            remote_end,
            pending: Vec::new(),
            pending_at: 0,
            written: None,
            taken: 0,
            ended: false,
        })
    }
}

fn start(conn: Box<dyn crate::AsyncStream>) -> Arc<Worker> {
    let (output, frames) = mpsc::unbounded_channel();
    let worker = Arc::new(Worker {
        output,
        sessions: Mutex::default(),
        opened: AtomicUsize::new(0),
        closed: AtomicBool::new(false),
        tasks: Mutex::default(),
    });
    let (reader, writer) = tokio::io::split(conn);
    let tasks = vec![
        ours_api::task::spawn(write(writer, frames, Arc::downgrade(&worker))),
        ours_api::task::spawn(read(reader, Arc::downgrade(&worker))),
        ours_api::task::spawn(monitor(Arc::downgrade(&worker))),
    ];
    worker
        .tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .extend(tasks);
    worker
}

async fn write(
    mut writer: impl AsyncWrite + Unpin,
    mut frames: mpsc::UnboundedReceiver<Frame0>,
    worker: std::sync::Weak<Worker>,
) {
    while let Some(frame) = frames.recv().await {
        let mut result = writer.write_all(&frame.bytes).await;
        if result.is_ok() && frames.is_empty() {
            result = writer.flush().await;
        }
        if let Some((queued, size)) = frame.queued {
            queued.fetch_sub(size, Ordering::SeqCst);
        }
        let failed = result.is_err();
        if let Some(written) = frame.written {
            let _ = written.send(result);
        }
        if failed {
            break;
        }
    }
    if let Some(worker) = worker.upgrade() {
        worker.close();
    }
}

async fn read(mut reader: impl AsyncRead + Unpin, worker: std::sync::Weak<Worker>) {
    let mut input = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    'connection: loop {
        loop {
            let frame = match Frame::parse(&input) {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(error) => {
                    tracing::debug!("mux.cool: {error}");
                    break 'connection;
                }
            };
            let Some(worker) = worker.upgrade() else {
                return;
            };
            let session = worker
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&frame.session)
                .map(|inbox| inbox.data.clone());
            match frame.status {
                STATUS_KEEP => {
                    if let (Some(data), Some(session)) = (frame.data.clone(), &session) {
                        let from = frame
                            .open
                            .as_ref()
                            .map(|(_, destination)| destination.clone());
                        if session.send((input[data].to_vec(), from)).await.is_err() {
                            worker.end(frame.session, false);
                        }
                    } else if frame.data.is_some() {
                        worker.end(frame.session, false);
                    }
                }
                STATUS_END => {
                    let session = worker
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&frame.session);
                    if let Some(session) = session {
                        // Publish the terminal status before closing the data queue. It can be
                        // full, and must still deliver its last payload before reporting the end.
                        let _ = session.end.send(frame.option & OPTION_ERROR != 0);
                    }
                }
                _ => {}
            }
            input.drain(..frame.len);
        }
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(read) => input.extend_from_slice(&chunk[..read]),
        }
    }
    if let Some(worker) = worker.upgrade() {
        worker.close();
    }
}

async fn monitor(worker: std::sync::Weak<Worker>) {
    let mut seen = usize::MAX;
    loop {
        tokio::time::sleep(IDLE_CHECK).await;
        let Some(worker) = worker.upgrade() else {
            return;
        };
        let opened = worker.opened.load(Ordering::SeqCst);
        if worker
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
            && (opened == seen || opened >= MAX_SESSIONS)
        {
            worker.close();
            return;
        }
        seen = opened;
    }
}

/// A TCP session, or the session under a [`PacketSession`].
pub struct Session {
    worker: Arc<Worker>,
    id: u16,
    network: u8,
    destination: Destination,
    opened: bool,
    input: mpsc::Receiver<(Vec<u8>, Option<Destination>)>,
    remote_end: oneshot::Receiver<bool>,
    pending: Vec<u8>,
    pending_at: usize,
    written: Option<oneshot::Receiver<io::Result<()>>>,
    taken: usize,
    ended: bool,
}

impl Session {
    /// A frame of `data`, if any; the first opens the session. A UDP frame names the packet's
    /// address.
    fn frame(&mut self, data: Option<&[u8]>, to: Option<&Destination>) -> io::Result<Vec<u8>> {
        let mut frame = Vec::with_capacity(32 + data.map_or(0, <[u8]>::len));
        let option = if data.is_some() { OPTION_DATA } else { 0 };
        if self.opened {
            frame_header(
                &mut frame,
                self.id,
                STATUS_KEEP,
                option,
                to.map(|to| (NETWORK_UDP, to)),
            )?;
        } else {
            frame_header(
                &mut frame,
                self.id,
                STATUS_NEW,
                option,
                Some((self.network, &self.destination)),
            )?;
            if self.network == NETWORK_UDP {
                // Xray's client sends the XUDP global ID with a UDP session; zero asks for none.
                let length = u16::from_be_bytes([frame[0], frame[1]]) + 8;
                frame[..2].copy_from_slice(&length.to_be_bytes());
                frame.extend_from_slice(&[0; 8]);
            }
            self.opened = true;
        }
        if let Some(data) = data {
            frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
            frame.extend_from_slice(data);
        }
        Ok(frame)
    }

    /// Opens the session without data, for a peer that speaks first, as Xray does when the
    /// first payload does not come at once.
    fn open_empty(&mut self) -> io::Result<()> {
        if !self.opened {
            let frame = self.frame(None, None)?;
            self.worker.send(frame, None, None)?;
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if !self.ended {
            self.worker.end(self.id, false);
        }
    }
}

impl AsyncRead for Session {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.open_empty()?;
        loop {
            if this.pending_at < this.pending.len() {
                let take = buf.remaining().min(this.pending.len() - this.pending_at);
                buf.put_slice(&this.pending[this.pending_at..this.pending_at + take]);
                this.pending_at += take;
                return Poll::Ready(Ok(()));
            }
            if let Some((data, _)) = ready!(this.input.poll_recv(cx)) {
                this.pending = data;
                this.pending_at = 0;
                continue;
            }
            return match this.remote_end.try_recv() {
                Ok(true) => {
                    this.ended = true;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "mux: remote closed",
                    )))
                }
                Ok(false) => {
                    this.ended = true;
                    Poll::Ready(Ok(()))
                }
                Err(_) if this.ended => Poll::Ready(Ok(())),
                Err(_) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "mux: connection closed before the session ended",
                ))),
            };
        }
    }
}

impl AsyncWrite for Session {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(written) = &mut this.written {
            let result = ready!(Pin::new(written).poll(cx))
                .unwrap_or_else(|_| Err(io::ErrorKind::BrokenPipe.into()));
            this.written = None;
            result?;
            return Poll::Ready(Ok(std::mem::take(&mut this.taken)));
        }
        let data = &buf[..buf.len().min(MAX_DATA)];
        let frame = this.frame(Some(data), None)?;
        let (sender, receiver) = oneshot::channel();
        this.worker.send(frame, Some(sender), None)?;
        this.written = Some(receiver);
        this.taken = data.len();
        // The frame is taken: the caller sees it written once the connection took it.
        let result = ready!(Pin::new(this.written.as_mut().expect("just set")).poll(cx))
            .unwrap_or_else(|_| Err(io::ErrorKind::BrokenPipe.into()));
        this.written = None;
        result?;
        Poll::Ready(Ok(std::mem::take(&mut this.taken)))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(written) = &mut this.written {
            let result = ready!(Pin::new(written).poll(cx))
                .unwrap_or_else(|_| Err(io::ErrorKind::BrokenPipe.into()));
            this.written = None;
            result?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        let this = self.get_mut();
        if !this.ended {
            this.ended = true;
            this.worker.end(this.id, false);
        }
        Poll::Ready(Ok(()))
    }
}

/// A UDP flow: each packet a frame naming its address.
pub struct PacketSession {
    session: Session,
    queued: Arc<AtomicUsize>,
    destination: Destination,
}

impl PacketConn for PacketSession {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        match ready!(self.session.input.poll_recv(cx)) {
            Some((data, from)) => {
                let mut packet = packet_buf(data.len());
                packet.extend_from_slice(&data).map_err(io::Error::other)?;
                Poll::Ready(Ok((
                    packet,
                    from.unwrap_or_else(|| self.destination.clone()),
                )))
            }
            None => {
                self.session.ended |= self.session.remote_end.try_recv().is_ok();
                Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
            }
        }
    }

    fn poll_send_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.session.worker.closed.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux: connection closed",
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        // Xray's reader ends the whole connection on a packet over its 8 KiB buffer: such a
        // packet is dropped here instead.
        if packet.len() > MAX_PACKET
            || self.queued.load(Ordering::SeqCst) + packet.len() > UDP_QUEUE
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let frame = self.session.frame(Some(&packet), Some(destination))?;
        self.queued.fetch_add(frame.len(), Ordering::SeqCst);
        let size = frame.len();
        self.session
            .worker
            .send(frame, None, Some((Arc::clone(&self.queued), size)))
    }
}

tokio::task_local! { static DIAL_METADATA: ours_api::Metadata; }

/// Puts `base` behind Xray's mux; `tcp` and `udp` say what the outbound carries.
pub fn wrap(
    base: Arc<dyn ours_api::Outbound>,
    config: &XrayConfig,
    tcp: bool,
    udp: bool,
) -> Result<Arc<dyn ours_api::Outbound>, String> {
    let options = config.options()?;
    let dial_base = Arc::clone(&base);
    let dial: Dialer = Arc::new(move || {
        let base = Arc::clone(&dial_base);
        Box::pin(async move {
            let mut metadata = DIAL_METADATA
                .try_with(Clone::clone)
                .map_err(io::Error::other)?;
            metadata.network = ours_api::Network::Tcp;
            metadata.destination = Destination::Domain(crate::cool::DESTINATION.into(), PORT);
            metadata.learn().resolved.clear();
            Ok(Box::new(base.connect_stream(&metadata).await?) as Box<dyn crate::AsyncStream>)
        })
    });
    Ok(Arc::new(XrayMux {
        tcp_pool: options
            .tcp
            .map(|concurrency| Pool::new(Arc::clone(&dial), concurrency)),
        udp_pool: options
            .udp
            .map(|concurrency| Pool::new(Arc::clone(&dial), concurrency)),
        udp_443: options.udp_443,
        base,
        tcp,
        udp,
    }))
}

struct XrayMux {
    base: Arc<dyn ours_api::Outbound>,
    tcp_pool: Option<Arc<Pool>>,
    udp_pool: Option<Arc<Pool>>,
    udp_443: Udp443,
    tcp: bool,
    udp: bool,
}

impl ours_api::Outbound for XrayMux {
    fn server(&self) -> Option<&ours_api::Destination> {
        self.base.server()
    }

    fn kind(&self) -> &'static str {
        self.base.kind()
    }

    fn tag(&self) -> &str {
        self.base.tag()
    }

    fn supports(&self, network: ours_api::Network) -> bool {
        match network {
            ours_api::Network::Tcp => self.tcp,
            ours_api::Network::Udp => self.udp,
        }
    }

    fn multiplex(&self) -> bool {
        true
    }

    fn connect_stream<'a>(
        &'a self,
        metadata: &'a ours_api::Metadata,
    ) -> ours_api::BoxFuture<'a, io::Result<ours_api::Stream>> {
        Box::pin(async move {
            if !self.tcp {
                return Err(io::ErrorKind::Unsupported.into());
            }
            let Some(pool) = &self.tcp_pool else {
                return self.base.connect_stream(metadata).await;
            };
            let session = DIAL_METADATA
                .scope(metadata.clone(), pool.connect(metadata.destination.clone()))
                .await?;
            Ok(ours_api::Stream::Boxed(Box::new(session)))
        })
    }

    fn connect_packet<'a>(
        &'a self,
        metadata: &'a ours_api::Metadata,
    ) -> ours_api::BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async move {
            if !self.udp {
                return Err(io::ErrorKind::Unsupported.into());
            }
            let port = match &metadata.destination {
                Destination::Socket(address) => address.port(),
                Destination::Domain(_, port) => *port,
            };
            let pool = match (&self.udp_pool, port == 443, self.udp_443) {
                (_, true, Udp443::Reject) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "XUDP rejected UDP/443 traffic",
                    ));
                }
                (Some(pool), false, _) | (Some(pool), true, Udp443::Allow) => pool,
                _ => return self.base.connect_packet(metadata).await,
            };
            let flow = DIAL_METADATA
                .scope(
                    metadata.clone(),
                    pool.connect_packet(metadata.destination.clone()),
                )
                .await?;
            Ok(Box::new(flow) as Box<dyn PacketConn>)
        })
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        self.base.host_cell()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_follow_xray() {
        let options = XrayConfig::default().options().unwrap();
        assert_eq!(
            options,
            XrayOptions {
                tcp: Some(8),
                udp: Some(16),
                udp_443: Udp443::Reject
            }
        );
        let off = XrayConfig {
            concurrency: -1,
            xudp_concurrency: 4,
            xudp_proxy_udp_443: "skip".into(),
        }
        .options()
        .unwrap();
        assert_eq!(
            off,
            XrayOptions {
                tcp: None,
                udp: Some(4),
                udp_443: Udp443::Skip
            }
        );
        assert!(
            XrayConfig {
                concurrency: 2000,
                ..Default::default()
            }
            .options()
            .is_err()
        );
    }

    /// The server side the VLESS inbound runs, as a peer: echoes each session back.
    async fn echo_server(conn: tokio::io::DuplexStream) {
        let (mut reader, mut writer) = tokio::io::split(conn);
        let mut input = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            while let Some(frame) = Frame::parse(&input).unwrap() {
                let mut reply = Vec::new();
                if let Some(data) = frame.data.clone() {
                    let to = (frame.status == STATUS_KEEP)
                        .then_some(())
                        .and(frame.open.as_ref().map(|(_, to)| to));
                    frame_header(
                        &mut reply,
                        frame.session,
                        STATUS_KEEP,
                        OPTION_DATA,
                        to.map(|to| (NETWORK_UDP, to)),
                    )
                    .unwrap();
                    reply.extend_from_slice(&((data.end - data.start) as u16).to_be_bytes());
                    reply.extend_from_slice(&input[data]);
                }
                if frame.status == STATUS_END {
                    frame_header(&mut reply, frame.session, STATUS_END, 0, None).unwrap();
                }
                writer.write_all(&reply).await.unwrap();
                input.drain(..frame.len);
            }
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(read) => input.extend_from_slice(&chunk[..read]),
            }
        }
    }

    fn pool(concurrency: usize, dials: Arc<AtomicUsize>) -> Arc<Pool> {
        let dial: Dialer = Arc::new(move || {
            dials.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                let (client, server) = tokio::io::duplex(1 << 16);
                tokio::spawn(echo_server(server));
                Ok(Box::new(client) as Box<dyn crate::AsyncStream>)
            })
        });
        Pool::new(dial, concurrency)
    }

    #[tokio::test]
    async fn a_closed_worker_preserves_the_distinction_between_end_and_truncation() {
        for send_end in [true, false] {
            let (client, mut peer) = tokio::io::duplex(64);
            let client = Mutex::new(Some(client));
            let dial: Dialer = Arc::new(move || {
                let client = client.lock().unwrap().take().unwrap();
                Box::pin(async { Ok(Box::new(client) as Box<dyn crate::AsyncStream>) })
            });
            let pool = Pool::new(dial, 1);
            let mut session = pool
                .connect(Destination::Socket("127.0.0.1:80".parse().unwrap()))
                .await
                .unwrap();
            session.write_all(b"request").await.unwrap();
            if send_end {
                let mut frame = Vec::new();
                frame_header(&mut frame, session.id, STATUS_END, 0, None).unwrap();
                peer.write_all(&frame).await.unwrap();
            }
            drop(peer);

            let mut buf = [0];
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(1), session.read(&mut buf))
                    .await
                    .unwrap();
            if send_end {
                assert_eq!(read.unwrap(), 0);
                assert_eq!(session.read(&mut buf).await.unwrap(), 0);
            } else {
                assert_eq!(read.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
            }
        }
    }

    #[tokio::test]
    async fn sessions_share_connections_up_to_the_concurrency() {
        let dials = Arc::new(AtomicUsize::new(0));
        let pool = pool(2, Arc::clone(&dials));
        let destination = Destination::Socket("127.0.0.1:80".parse().unwrap());
        let mut sessions = Vec::new();
        for index in 0..3u8 {
            let mut session = pool.connect(destination.clone()).await.unwrap();
            let data = vec![index; 20_000];
            session.write_all(&data).await.unwrap();
            let mut back = vec![0u8; data.len()];
            session.read_exact(&mut back).await.unwrap();
            assert_eq!(back, data, "session {index}");
            sessions.push(session);
        }
        assert_eq!(dials.load(Ordering::SeqCst), 2);
        drop(sessions);
        let mut session = pool.connect(destination).await.unwrap();
        session.write_all(b"again").await.unwrap();
        let mut back = [0u8; 5];
        session.read_exact(&mut back).await.unwrap();
        assert_eq!(
            dials.load(Ordering::SeqCst),
            2,
            "a freed place is taken again"
        );
    }

    #[tokio::test]
    async fn a_packet_flow_names_each_address() {
        let pool = pool(4, Arc::new(AtomicUsize::new(0)));
        let first = Destination::Socket("127.0.0.1:53".parse().unwrap());
        let other = Destination::Socket("10.0.0.1:5353".parse().unwrap());
        let mut flow = pool.connect_packet(first.clone()).await.unwrap();
        for to in [&first, &other, &first] {
            let mut packet = packet_buf(3);
            packet.extend_from_slice(b"abc").unwrap();
            flow.send(packet, to).unwrap();
            let (back, from) = tokio::time::timeout(
                Duration::from_secs(2),
                std::future::poll_fn(|cx| flow.poll_recv(cx)),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!((&back[..], &from), (&b"abc"[..], to));
        }
    }
}
