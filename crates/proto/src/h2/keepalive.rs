//! HTTP/2 read-idle probes; the connection keeps polling while waiting for a pong.
use ours_api::Stream;
use ours_api::lock;
use ours_api::stream::{ReadForm, WriteForm};
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone)]
pub struct Activity(
    Arc<Mutex<tokio::time::Instant>>,
    Arc<std::sync::atomic::AtomicUsize>,
);
impl Default for Activity {
    fn default() -> Self {
        Self(
            Arc::new(Mutex::new(tokio::time::Instant::now())),
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        )
    }
}
/// Counts logical streams while they own a connection.
pub struct Active(Arc<std::sync::atomic::AtomicUsize>);
impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}
impl Activity {
    pub fn open(&self) -> Active {
        self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Active(Arc::clone(&self.1))
    }

    fn touch(&self) {
        *lock(&self.0) = tokio::time::Instant::now();
    }
    pub async fn probe(
        self,
        ping: ours_h2::client::SendRequest,
        idle: Duration,
        timeout: Duration,
        permit_without_stream: bool,
    ) -> io::Result<()> {
        if idle.is_zero() {
            return std::future::pending().await;
        }
        loop {
            let last = *lock(&self.0);
            tokio::time::sleep_until(last + idle).await;
            if !permit_without_stream && self.1.load(std::sync::atomic::Ordering::Relaxed) == 0 {
                self.touch();
                continue;
            }
            if lock(&self.0).elapsed() < idle {
                continue;
            }
            tokio::time::timeout(
                timeout,
                std::future::poll_fn(|cx| ping.poll_ping(cx).map_err(io::Error::from)),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP/2 ping timed out"))??;
            self.touch();
        }
    }
    pub fn wrap(&self, stream: Stream) -> H2Io {
        H2Io {
            stream,
            activity: Some(self.clone()),
        }
    }
}

/// A connection as HTTP/2 reads it: through the stream's own ranges read where it has one,
/// touching the client's read-idle clock on every read.
pub struct H2Io {
    stream: Stream,
    activity: Option<Activity>,
}

impl H2Io {
    pub fn new(stream: Stream) -> H2Io {
        H2Io {
            stream,
            activity: None,
        }
    }

    fn touch(&self) {
        if let Some(activity) = &self.activity {
            activity.touch();
        }
    }
}

impl AsyncRead for H2Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.stream).poll_read(cx, buf);
        if buf.filled().len() > before {
            this.touch();
        }
        result
    }
}
impl AsyncWrite for H2Io {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, data)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

impl ours_h2::Io for H2Io {
    fn poll_read_ranges(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<std::ops::Range<usize>>,
    ) -> Option<Poll<io::Result<usize>>> {
        let ReadForm::Ranges(reader) = self.stream.read_form().unless_spliced() else {
            return None;
        };
        let read = reader.poll_read_ranges(cx, buf, data);
        if matches!(read, Poll::Ready(Ok(n)) if n > 0) {
            self.touch();
        }
        Some(read)
    }

    fn record_room(&mut self) -> Option<ours_bufpool::RecordRoom> {
        match self.stream.write_form() {
            WriteForm::Records(writer) => Some(writer.record_room()),
            _ => None,
        }
    }

    fn poll_write_records(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<ours_bufpool::Buf>,
        records: &[std::ops::Range<usize>],
    ) -> Poll<io::Result<()>> {
        match self.stream.write_form() {
            WriteForm::Records(writer) => writer.poll_write_records(cx, buf, records),
            _ => Poll::Ready(Err(io::ErrorKind::Unsupported.into())),
        }
    }
}
