//! The frames a smux or yamux session sends: its streams queue them, one task writes them out
//! in batches, so a stream does not wait for the connection between frames.

use ours_api::lock;
use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::sync::{Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;

/// Bytes waiting for the connection before the streams' writes wait too.
const LIMIT: usize = 256 * 1024;
/// The most frames one write takes.
const BATCH: usize = 32;
/// Answers to the peer's own frames waiting for the connection before the peer is cut off: one
/// that sends and never reads would otherwise grow the queue without end.
#[cfg(feature = "yamux")]
pub(crate) const MAX_REPLIES: usize = 4096;

/// A header and the data that follows it.
pub(crate) struct Frame {
    head: [u8; 12],
    head_len: u8,
    data: Bytes,
}

impl Frame {
    pub(crate) fn new(head: &[u8], data: Bytes) -> Frame {
        let mut bytes = [0; 12];
        bytes[..head.len()].copy_from_slice(head);
        Frame {
            head: bytes,
            head_len: head.len() as u8,
            data,
        }
    }

    fn head(&self) -> &[u8] {
        &self.head[..usize::from(self.head_len)]
    }

    fn len(&self) -> usize {
        usize::from(self.head_len) + self.data.len()
    }
}

#[derive(Default)]
struct Queue {
    frames: VecDeque<Frame>,
    bytes: usize,
    /// Frames queued and written since the session began; a frame's number is the count of
    /// frames queued with it.
    queued: u64,
    written: u64,
    /// Numbers of the replies not yet written.
    #[cfg(feature = "yamux")]
    replies: VecDeque<u64>,
    waiting: Vec<Waker>,
    closed: bool,
}

impl Queue {
    fn enqueue(&mut self, frame: Frame) -> u64 {
        self.bytes += frame.len();
        self.frames.push_back(frame);
        self.queued += 1;
        self.queued
    }

    /// A relay polls both directions of a stream on every wake, so the same waker comes back
    /// many times while the connection stalls.
    fn wait(&mut self, cx: &Context<'_>) {
        if !self.waiting.iter().any(|waker| waker.will_wake(cx.waker())) {
            self.waiting.push(cx.waker().clone());
        }
    }
}

#[derive(Default)]
pub(crate) struct Outbox {
    queue: Mutex<Queue>,
    writer: Notify,
}

impl Outbox {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        lock(&self.queue)
    }

    /// Queues `frame` however much waits already, as control frames go; its number, `None`
    /// once the session is closed.
    pub(crate) fn push(&self, frame: Frame) -> Option<u64> {
        let mut queue = self.lock();
        if queue.closed {
            return None;
        }
        let number = queue.enqueue(frame);
        drop(queue);
        self.writer.notify_one();
        Some(number)
    }

    /// Queues `frame`, an answer the peer asked for, unless `MAX_REPLIES` of those wait already;
    /// false when refused.
    #[cfg(feature = "yamux")]
    pub(crate) fn push_reply(&self, frame: Frame) -> bool {
        let mut queue = self.lock();
        let written = queue.written;
        while queue
            .replies
            .front()
            .is_some_and(|&number| number <= written)
        {
            queue.replies.pop_front();
        }
        if queue.replies.len() >= MAX_REPLIES {
            return false;
        }
        if queue.closed {
            return true;
        }
        let number = queue.enqueue(frame);
        queue.replies.push_back(number);
        drop(queue);
        self.writer.notify_one();
        true
    }

    /// Queues the frames `frames` makes unless the connection holds enough already; ready with
    /// the number of the last, `None` once the session is closed.
    pub(crate) fn poll_push<F: IntoIterator<Item = Frame>>(
        &self,
        cx: &mut Context<'_>,
        frames: impl FnOnce() -> F,
    ) -> Poll<Option<u64>> {
        let mut queue = self.lock();
        if queue.closed {
            return Poll::Ready(None);
        }
        if queue.bytes >= LIMIT {
            queue.wait(cx);
            return Poll::Pending;
        }
        for frame in frames() {
            queue.enqueue(frame);
        }
        let number = queue.queued;
        drop(queue);
        self.writer.notify_one();
        Poll::Ready(Some(number))
    }

    /// Ready with whether frame `number` reached the connection; false when the session closed
    /// before.
    pub(crate) fn poll_written(&self, cx: &mut Context<'_>, number: u64) -> Poll<bool> {
        let mut queue = self.lock();
        if queue.written >= number {
            return Poll::Ready(true);
        }
        if queue.closed && queue.bytes == 0 {
            return Poll::Ready(false);
        }
        queue.wait(cx);
        Poll::Pending
    }

    pub(crate) async fn written(&self, number: u64) -> bool {
        std::future::poll_fn(|cx| self.poll_written(cx, number)).await
    }

    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.lock().frames.len()
    }

    /// Takes no more frames; those queued still go out unless the writer failed.
    pub(crate) fn close(&self) {
        let waiting = {
            let mut queue = self.lock();
            queue.closed = true;
            std::mem::take(&mut queue.waiting)
        };
        waiting.into_iter().for_each(Waker::wake);
        self.writer.notify_one();
    }

    /// Drops what is queued after the connection failed, waking whoever waits for it.
    pub(crate) fn fail(&self) {
        let waiting = {
            let mut queue = self.lock();
            queue.closed = true;
            queue.frames.clear();
            queue.bytes = 0;
            std::mem::take(&mut queue.waiting)
        };
        waiting.into_iter().for_each(Waker::wake);
        self.writer.notify_one();
    }

    /// Writes the queued frames to `conn` until the outbox is closed and empty, or a write fails.
    pub(crate) async fn run<W: AsyncWrite + Unpin>(&self, conn: &mut W) -> io::Result<()> {
        let mut batch = Vec::with_capacity(BATCH);
        loop {
            {
                let mut queue = self.lock();
                let count = queue.frames.len().min(BATCH);
                batch.extend(queue.frames.drain(..count));
                if batch.is_empty() && queue.closed {
                    return Ok(());
                }
            }
            if batch.is_empty() {
                self.writer.notified().await;
                continue;
            }
            let bytes: usize = batch.iter().map(Frame::len).sum();
            write_batch(conn, &batch, bytes).await?;
            conn.flush().await?;
            let count = batch.len() as u64;
            batch.clear();
            let waiting = {
                let mut queue = self.lock();
                queue.bytes -= bytes;
                queue.written += count;
                std::mem::take(&mut queue.waiting)
            };
            waiting.into_iter().for_each(Waker::wake);
        }
    }
}

/// One write for the whole batch: a connection that takes no vectored writes gets it joined,
/// or a TLS record or shadowsocks chunk would carry each header alone.
async fn write_batch<W: AsyncWrite + Unpin>(
    conn: &mut W,
    batch: &[Frame],
    bytes: usize,
) -> io::Result<()> {
    if !conn.is_write_vectored() {
        let mut joined = ours_bufpool::take_vec(bytes);
        for frame in batch {
            joined.extend_from_slice(frame.head());
            joined.extend_from_slice(&frame.data);
        }
        conn.write_all(&joined).await?;
        let _ = ours_bufpool::recycle_vec(joined);
        return Ok(());
    }
    let mut slices = [IoSlice::new(&[]); 2 * BATCH];
    let mut count = 0;
    for frame in batch {
        for part in [frame.head(), &frame.data[..]] {
            if !part.is_empty() {
                slices[count] = IoSlice::new(part);
                count += 1;
            }
        }
    }
    let mut slices = &mut slices[..count];
    while !slices.is_empty() {
        match conn.write_vectored(slices).await? {
            0 => return Err(io::ErrorKind::WriteZero.into()),
            n => IoSlice::advance_slices(&mut slices, n),
        }
    }
    Ok(())
}
