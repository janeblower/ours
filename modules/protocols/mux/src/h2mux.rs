//! sing-mux h2mux: one HTTP/2 CONNECT request per stream.
use std::io;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, mpsc};

use crate::AsyncStream;

struct Shared {
    closed: AtomicBool,
    active: AtomicUsize,
    task: std::sync::Mutex<Option<tokio::task::AbortHandle>>,
}

enum Client {
    New(Option<Box<dyn AsyncStream>>),
    Ready(ours_h2::client::SendRequest),
}

/// Windows as for the HTTP/2 transports: a stream carries one proxied connection.
fn config() -> ours_h2::Config {
    ours_h2::Config {
        stream_window: 1024 * 1024,
        connection_window: 8 * 1024 * 1024,
        max_concurrent_streams: u32::MAX,
        ..ours_h2::Config::default()
    }
}

pub struct Session {
    shared: Arc<Shared>,
    client: Mutex<Option<Client>>,
    incoming: Mutex<mpsc::Receiver<Stream>>,
}

impl Session {
    pub fn client(conn: impl AsyncStream + 'static) -> Arc<Self> {
        let (_, incoming) = mpsc::channel(1);
        Arc::new(Self {
            shared: Arc::new(Shared {
                closed: AtomicBool::new(false),
                active: AtomicUsize::new(0),
                task: std::sync::Mutex::new(None),
            }),
            client: Mutex::new(Some(Client::New(Some(Box::new(conn))))),
            incoming: Mutex::new(incoming),
        })
    }

    pub fn server(conn: impl AsyncStream + 'static) -> Arc<Self> {
        let (sender, incoming) = mpsc::channel(128);
        let session = Arc::new(Self {
            shared: Arc::new(Shared {
                closed: AtomicBool::new(false),
                active: AtomicUsize::new(0),
                task: std::sync::Mutex::new(None),
            }),
            client: Mutex::new(None),
            incoming: Mutex::new(incoming),
        });
        let shared = Arc::clone(&session.shared);
        let task = ours_api::task::spawn(async move {
            let mut connection = ours_h2::server::handshake(Io(Box::new(conn)), config());
            let ok = ours_h2::Fields::new().with(":status", "200");
            while let Some(result) = connection.accept().await {
                let Ok((_, mut stream)) = result else { break };
                if stream.send_response(&ok, false).is_err() {
                    continue;
                }
                if sender
                    .send(Stream::new(stream, None, Arc::clone(&shared)))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            shared.closed.store(true, Ordering::Release);
        });
        *session
            .shared
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task.abort_handle());
        session
    }

    pub async fn open(&self) -> io::Result<Stream> {
        if self.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let mut client = self.client.lock().await;
        let state = client.as_mut().ok_or(io::ErrorKind::Unsupported)?;
        if let Client::New(conn) = state {
            let conn = conn.take().ok_or(io::ErrorKind::BrokenPipe)?;
            let (sender, connection) = ours_h2::client::handshake(Io(conn), config());
            let shared = Arc::clone(&self.shared);
            let task = ours_api::task::spawn(async move {
                let _ = connection.await;
                shared.closed.store(true, Ordering::Release);
            });
            *self
                .shared
                .task
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task.abort_handle());
            *state = Client::Ready(sender);
        }
        let Client::Ready(sender) = state else {
            unreachable!()
        };
        std::future::poll_fn(|cx| sender.poll_ready(cx)).await?;
        let request = ours_h2::Fields::new()
            .with(":method", "CONNECT")
            .with(":authority", "localhost");
        let (response, stream) = sender.send_request(&request, false)?;
        Ok(Stream::new(
            stream,
            Some(response),
            Arc::clone(&self.shared),
        ))
    }

    pub async fn accept(&self) -> io::Result<Stream> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }
    pub fn num_streams(&self) -> usize {
        self.shared.active.load(Ordering::Relaxed)
    }
    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
        let task = self
            .shared
            .task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            task.abort();
        }
    }
}

/// The session's connection as HTTP/2 runs over it.
struct Io(Box<dyn AsyncStream>);

impl AsyncRead for Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Io {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().0).poll_write(cx, data)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().0).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().0).poll_shutdown(cx)
    }
}

impl ours_h2::Io for Io {}

pub struct Stream {
    stream: ours_h2::Stream,
    response: Option<ours_h2::ResponseFuture>,
    shared: Arc<Shared>,
}

impl Stream {
    fn new(
        stream: ours_h2::Stream,
        response: Option<ours_h2::ResponseFuture>,
        shared: Arc<Shared>,
    ) -> Self {
        shared.active.fetch_add(1, Ordering::Relaxed);
        Self {
            stream,
            response,
            shared,
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(response) = &mut this.response {
            let fields = ready!(Pin::new(response).poll(cx))?;
            this.response = None;
            if fields.status() != Some(200) {
                return Poll::Ready(Err(io::Error::other(format!(
                    "h2mux: status {}",
                    fields.get_str(":status").unwrap_or("")
                ))));
            }
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.shared.active.fetch_sub(1, Ordering::Relaxed);
    }
}
