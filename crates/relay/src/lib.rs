//! Moving data between the two sides of a connection, both directions in one task.
//!
//! Each direction is joined in the kernel with splice once both of its ends are sockets the
//! process need not see into: plain TCP, kernel TLS, or a protocol that is done with its framing.
//! Until then it is copied through a buffer taken from a pool only while there is data: an idle
//! connection holds none.

pub mod tproxy;
pub mod udpnat;

use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use ours_net_sys::splice;
use ours_net_sys::zerocopy::{self, MAX_SLICES, MIN_WRITE};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, sleep};
use tracing::info;

use ours_api::adapter::{BoxFuture, Outbound};
use ours_api::dispatch::{HALF_CLOSE_TIMEOUT, PAYLOAD_TIMEOUT};
use ours_api::session::{Destination, Metadata};
use ours_api::stream::{PacketConn, ReadForm, Stream, WriteForm, WriteFrom};
use ours_bufpool::{Buf, huge_stream_pool, jumbo_stream_pool, large_stream_pool, stream_pool};
use ours_runtime::balance::Activity;

/// Relays both ways until both sides have closed, or one has and the other way stays idle for
/// [`HALF_CLOSE_TIMEOUT`]; returns the bytes sent each way.
pub async fn relay_stream(inbound: Stream, outbound: Stream) -> io::Result<(u64, u64)> {
    let ended = relay_stream_ended(inbound, outbound, None, HALF_CLOSE_TIMEOUT).await;
    match ended.error {
        Some(error) => Err(error),
        None => Ok((ended.up, ended.down)),
    }
}

/// How a relayed connection ended.
#[derive(Debug)]
pub struct Ended {
    /// Bytes sent to the outbound side.
    pub up: u64,
    /// Bytes sent back to the inbound side.
    pub down: u64,
    /// The outbound side closed its way while the inbound side still had its own open, and the
    /// inbound side sent nothing after it: a server that hung up, not a target that is done
    /// sending while the client goes on.
    pub outbound_hung_up: bool,
    pub error: Option<io::Error>,
}

/// [`relay_stream`], counting into `counters`, telling also which side closed first and how much
/// moved before an error; a half-closed connection waits `half_close` for the other way to move.
pub async fn relay_stream_ended(
    mut inbound: Stream,
    mut outbound: Stream,
    counters: Option<Arc<ours_tracker::observe::Counters>>,
    half_close: Duration,
) -> Ended {
    let mut up = Way::Copy(Copy {
        awaits_payload: true,
        ..Copy::default()
    });
    let mut down = Way::Copy(Copy::default());
    let mut activity = Activity::here();
    let mut half_closed: Option<(Pin<Box<tokio::time::Sleep>>, u64)> = None;
    // What had gone up when the outbound side closed its way first.
    let mut outbound_first: Option<u64> = None;
    let mut finish_up = None;
    let mut result = poll_fn(|cx| {
        let up_done = up.poll(cx, &mut inbound, &mut outbound);
        let down_done = down.poll(cx, &mut outbound, &mut inbound);
        let moved = up.total() + down.total();
        activity.moved(moved);
        if let Some(counters) = &counters {
            counters.set(up.total(), down.total());
        }
        let ended = |error, outbound_first: Option<u64>| {
            Poll::Ready(Ended {
                up: up.total(),
                down: down.total(),
                outbound_hung_up: outbound_first == Some(up.total()),
                error,
            })
        };
        let (up_done, down_done) = match (up_done, down_done) {
            (Ok(up_done), Ok(down_done)) => (up_done, down_done),
            (Err(error), Ok(down_done)) => {
                finish_up = down_done.is_pending().then_some(false);
                return ended(Some(error), outbound_first);
            }
            (Ok(up_done), Err(error)) => {
                finish_up = up_done.is_pending().then_some(true);
                return ended(Some(error), outbound_first);
            }
            (Err(error), Err(_)) => return ended(Some(error), outbound_first),
        };
        match (up_done.is_ready(), down_done.is_ready()) {
            (true, true) => return ended(None, outbound_first),
            (false, false) => return Poll::Pending,
            (false, true) if half_closed.is_none() => outbound_first = Some(up.total()),
            _ => {}
        }
        // A peer that never closes its side would hold the connection for good.
        let (timer, seen) = half_closed.get_or_insert_with(|| (Box::pin(sleep(half_close)), moved));
        if *seen != moved {
            *seen = moved;
            timer.as_mut().reset(Instant::now() + half_close);
        }
        if timer.as_mut().poll(cx).is_ready() {
            return ended(None, outbound_first);
        }
        Poll::Pending
    })
    .await;

    if let Some(finish_up) = finish_up {
        let (way, to) = if finish_up {
            (&mut up, &mut outbound)
        } else {
            (&mut down, &mut inbound)
        };
        // Give buffered data a chance to reach the peer, keeping the original I/O error.
        let _ = tokio::time::timeout(
            ERROR_DRAIN_TIMEOUT,
            poll_fn(|cx| {
                let done = way.poll_finish(cx, to);
                if finish_up {
                    result.up = way.total();
                } else {
                    result.down = way.total();
                }
                activity.moved(result.up + result.down);
                if let Some(counters) = &counters {
                    counters.set(result.up, result.down);
                }
                done
            }),
        )
        .await;
    }
    result
}

/// Time to finish writing buffered data after the other direction fails.
const ERROR_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

/// One direction: copied through the process until both ends let splice through, spliced from
/// then on.
enum Way {
    Copy(Copy),
    Splice(splice::Direction),
}

impl Way {
    fn total(&self) -> u64 {
        match self {
            Way::Copy(copy) => copy.total,
            Way::Splice(direction) => direction.total(),
        }
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>, to: &mut Stream) -> Poll<io::Result<()>> {
        match self {
            Way::Copy(copy) => {
                if copy.done {
                    return Poll::Ready(Ok(()));
                }
                ready!(copy.poll_drain(cx, to))?;
                if copy.unflushed {
                    ready!(Pin::new(&mut *to).poll_flush(cx))?;
                    copy.unflushed = false;
                }
                Pin::new(to).poll_shutdown(cx)
            }
            Way::Splice(direction) => {
                let mut to = to
                    .write_form()
                    .side()
                    .expect("a side that let splice through keeps doing so");
                match direction.poll_finish(cx, &mut to) {
                    Ok(done) => done.map(Ok),
                    Err(error) => Poll::Ready(Err(error)),
                }
            }
        }
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut Stream,
        to: &mut Stream,
    ) -> io::Result<Poll<()>> {
        loop {
            match self {
                Way::Copy(copy) => match copy.poll(cx, from, to)? {
                    Step::Done => return Ok(Poll::Ready(())),
                    Step::Pending => return Ok(Poll::Pending),
                    Step::Splice => {
                        let mut stash = to.take_write_head();
                        stash.extend(from.take_read_pending());
                        *self = Way::Splice(splice::Direction::new(
                            stash,
                            copy.total,
                            std::mem::take(&mut copy.writable),
                        ));
                    }
                },
                Way::Splice(direction) => {
                    let (Some(mut from), Some(mut to)) =
                        (from.read_form().side(), to.write_form().side())
                    else {
                        unreachable!("a side that let splice through keeps doing so")
                    };
                    return direction.poll(cx, &mut from, &mut to);
                }
            }
        }
    }
}

enum Step {
    Done,
    Pending,
    /// Nothing is in flight and both ends let splice through.
    Splice,
}

/// Pieces of received data written in one call, and the most bytes gathered for it.
const RECEIVED_PIECES: usize = 64;
const RECEIVED_BYTES: usize = 256 * 1024;

/// The form the reading end gives data in now, as [`route`] tells them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reads {
    /// A plain TCP connection, which the relay reads itself.
    Socket,
    /// A protocol's socket, which only splice reads.
    Raw,
    Pieces,
    Ranges,
    Copy,
}

/// The form the writing end takes data in now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Writes {
    /// A plain TCP connection, which the relay writes itself.
    Socket,
    /// A protocol's socket, which only splice writes.
    Raw,
    /// `fill`: a plain socket can also be read straight into the writer's own buffer.
    Owned {
        fill: bool,
    },
    Records {
        fill: bool,
    },
    Copy,
}

/// How a step of a copy takes data in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    /// Both ends are sockets: the kernel moves the data.
    Splice,
    /// Pieces the reader holds, sent together; a reader that turns out to hold none is read as
    /// [`Reads::Copy`].
    Pieces(Out),
    /// A plain socket read straight into the writer's buffer, where it is framed or sealed.
    Fill,
    /// Records opened in place in a buffer of the relay's; their ranges are sent.
    Ranges(Out),
    /// Read into a buffer of the relay's with the writer's headroom, handed to the writer whole.
    Owned,
    /// Read into a buffer of the relay's and sent from it.
    Own(Out),
}

/// How data held in the process is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Out {
    /// MSG_ZEROCOPY for at least `MIN_WRITE` bytes in one send, the data left with the kernel
    /// until it reports the send complete; `writev` for less and where the socket refuses it.
    Zerocopy,
    /// `writev` into a plain socket.
    Writev,
    #[default]
    Write,
    WriteVectored,
}

/// The one place where the forms of the two ends pick the path: what is not listed is read into
/// a buffer of the relay's and copied. `all`: zerocopy goes [`zerocopy::Extent::All`] the way.
fn route(from: Reads, to: Writes, all: bool) -> Route {
    use Reads as R;
    use Writes as W;
    // Pieces and ranges are sent by zerocopy only when asked for: each send holds its buffer
    // until the peer acknowledges it, and a TLS relay grew by 10–16 MiB for no measured gain.
    let held = if all { Out::Zerocopy } else { Out::Writev };
    // Only a plain socket is sent to by zerocopy here. Every other writer frames, seals or
    // encrypts what it is given into buffers of its own and sends those itself, so whether they
    // go by zerocopy is the writer's (TLS sends its records so); the rows say why not here.
    match (from, to) {
        (R::Socket | R::Raw, W::Socket | W::Raw) => Route::Splice,
        (R::Pieces, W::Socket) => Route::Pieces(held),
        (R::Pieces, _) => Route::Pieces(Out::WriteVectored),
        // The writer seals or frames the data in its own buffer, read into straight from the
        // socket.
        (R::Socket, W::Owned { fill: true } | W::Records { fill: true }) => Route::Fill,
        // A reader of ranges is read whole instead: the writer frames the buffer as it is. The
        // buffer is the writer's from then on, and so is how it is sent.
        (_, W::Owned { .. }) => Route::Owned,
        (R::Ranges, W::Socket) => Route::Ranges(held),
        (R::Ranges, _) => Route::Ranges(Out::WriteVectored),
        (_, W::Socket) => Route::Own(Out::Zerocopy),
        // A protocol's socket is written through the protocol until both ends are spliced: some
        // (Vision) write it themselves past their TLS, and a second writer of the socket would
        // not see the readiness that zerocopy notices spoil.
        (_, W::Raw) => Route::Own(Out::Write),
        // A writer of records seals what it is written; only a plain socket fills them.
        (_, W::Records { .. } | W::Copy) => Route::Own(Out::Write),
    }
}

fn writes(to: &mut Stream) -> Writes {
    if let Stream::Tcp(_) = to {
        return Writes::Socket;
    }
    match to.write_form() {
        WriteForm::Raw(_) => Writes::Raw,
        WriteForm::Owned(writer) => Writes::Owned {
            fill: writer.write_from().is_some(),
        },
        WriteForm::Records(writer) => Writes::Records {
            fill: writer.write_from().is_some(),
        },
        WriteForm::Copy => Writes::Copy,
    }
}

/// `spliced`: whether the writer takes a raw side.
fn reads(from: &mut Stream, spliced: bool) -> Reads {
    if let Stream::Tcp(_) = from {
        return Reads::Socket;
    }
    let form = from.read_form();
    match if spliced { form } else { form.unless_spliced() } {
        ReadForm::Pieces(_) => Reads::Pieces,
        ReadForm::Ranges(_) => Reads::Ranges,
        ReadForm::Copy => Reads::Copy,
        _ => Reads::Raw,
    }
}

fn poll_piece(from: &mut Stream, cx: &mut Context<'_>) -> Option<Poll<io::Result<bytes::Bytes>>> {
    match from.read_form() {
        ReadForm::Pieces(reader) => reader.poll_read_piece(cx),
        _ => None,
    }
}

fn write_from(form: WriteForm<'_>) -> Option<&mut dyn WriteFrom> {
    match form {
        WriteForm::Owned(writer) => writer.write_from(),
        WriteForm::Records(writer) => writer.write_from(),
        _ => None,
    }
}

/// Sends `iov` by `out`; [`Out::Write`] sends the first slice only.
fn poll_send(
    writable: &mut ours_net_sys::zerocopy::Writable,
    cx: &mut Context<'_>,
    to: &mut Stream,
    out: Out,
    iov: &[io::IoSlice<'_>],
) -> Poll<io::Result<usize>> {
    match (out, to) {
        (Out::Zerocopy | Out::Writev, Stream::Tcp(tcp)) => writable.poll_writev(cx, tcp, iov),
        (Out::Write, to) => Pin::new(to).poll_write(cx, &iov[0]),
        (Out::WriteVectored, to) => Pin::new(to).poll_write_vectored(cx, iov),
        _ => Poll::Ready(Err(io::Error::other("socket send to another stream"))),
    }
}

/// Records opened in place in a buffer of the relay's, or the whole of it, left with the kernel.
struct HeldRanges(Arc<Buf>, Vec<std::ops::Range<usize>>);

impl zerocopy::Owned for HeldRanges {
    fn slices<'a>(&'a self, out: &mut [io::IoSlice<'a>]) -> usize {
        let mut count = 0;
        for (slot, range) in out.iter_mut().zip(&self.1) {
            *slot = io::IoSlice::new(&self.0[range.clone()]);
            count += 1;
        }
        count
    }
}

/// Pieces a reader handed over, left with the kernel: each keeps the allocation it lies in.
struct HeldPieces(Vec<bytes::Bytes>);

impl zerocopy::Owned for HeldPieces {
    fn slices<'a>(&'a self, out: &mut [io::IoSlice<'a>]) -> usize {
        let mut count = 0;
        for (slot, piece) in out.iter_mut().zip(&self.0) {
            *slot = io::IoSlice::new(piece);
            count += 1;
        }
        count
    }
}

/// Drops `written` bytes from the front of `ranges`.
fn advance(ranges: &mut Vec<std::ops::Range<usize>>, written: usize) {
    let mut left = written;
    let mut done = 0;
    for range in ranges.iter_mut() {
        let n = left.min(range.len());
        range.start += n;
        left -= n;
        if range.start < range.end {
            break;
        }
        done += 1;
    }
    ranges.drain(..done);
}

/// One direction of a copy.
#[derive(Default)]
struct Copy {
    /// Data read but not yet written.
    pending: Option<Buf>,
    /// Data read for a writer that takes the buffer whole.
    owned: Option<Buf>,
    /// Data the reader handed over as it held it, in pieces written together.
    received: std::collections::VecDeque<bytes::Bytes>,
    /// `pending` once left with the kernel by zerocopy, which reads it until it reports the send
    /// complete: the next read takes a new buffer from the pool.
    shared: Option<Arc<Buf>>,
    /// Data read into a buffer in pieces, where the reader left it (TLS records opened in
    /// place): the ranges of `pending` (or of `shared`) still to be written.
    ranges: Vec<std::ops::Range<usize>>,
    /// How `pending`, `ranges` and `received` are sent: what [`route`] chose when they were read.
    out: Out,
    zerocopy: ours_net_sys::zerocopy::Cache,
    /// Plain TCP is written through this, since zerocopy spoils the socket's own readiness.
    writable: ours_net_sys::zerocopy::Writable,
    unflushed: bool,
    /// Nothing has been written yet and the writer may be holding its request back for the
    /// first data: after [`PAYLOAD_TIMEOUT`] it is flushed once, or a server that speaks first
    /// never hears of the connection.
    awaits_payload: bool,
    payload_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    eof: bool,
    done: bool,
    total: u64,
}

impl Copy {
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut Stream,
        to: &mut Stream,
    ) -> io::Result<Step> {
        // The streams spend tokio's cooperative budget, so this loop yields to other tasks on
        // its own.
        loop {
            if self.done {
                return Ok(Step::Done);
            }
            if poll_unpend(self.poll_drain(cx, to))?.is_pending() {
                return Ok(Step::Pending);
            }
            if self.eof {
                if poll_unpend(Pin::new(&mut *to).poll_shutdown(cx))?.is_pending() {
                    return Ok(Step::Pending);
                }
                self.done = true;
                continue;
            }
            let writer = writes(to);
            let mut path = route(
                reads(from, matches!(writer, Writes::Socket | Writes::Raw)),
                writer,
                zerocopy::all(),
            );
            if path == Route::Splice {
                if self.unflushed {
                    if poll_unpend(Pin::new(&mut *to).poll_flush(cx))?.is_pending() {
                        return Ok(Step::Pending);
                    }
                    self.unflushed = false;
                }
                return Ok(Step::Splice);
            }
            if let Route::Pieces(out) = path {
                match poll_piece(from, cx) {
                    Some(Poll::Ready(chunk)) => {
                        let chunk = chunk?;
                        if chunk.is_empty() {
                            self.eof = true;
                            continue;
                        }
                        // What else the reader holds goes out in the same write: received data
                        // comes in pieces, a TLS record each when they were opened in place.
                        let mut queued = chunk.len();
                        self.received.push_back(chunk);
                        self.out = out;
                        while self.received.len() < RECEIVED_PIECES && queued < RECEIVED_BYTES {
                            match poll_piece(from, cx) {
                                Some(Poll::Ready(Ok(more))) if more.is_empty() => {
                                    self.eof = true;
                                    break;
                                }
                                Some(Poll::Ready(Ok(more))) => {
                                    queued += more.len();
                                    self.received.push_back(more);
                                }
                                Some(Poll::Ready(Err(error))) => return Err(error),
                                Some(Poll::Pending) | None => break,
                            }
                        }
                        continue;
                    }
                    Some(Poll::Pending) => return self.idle(cx, to),
                    None => path = route(Reads::Copy, writer, false),
                }
            }
            if path == Route::Fill {
                let Stream::Tcp(tcp) = &mut *from else {
                    unreachable!("only a plain socket fills a writer's buffer")
                };
                let writer = write_from(to.write_form()).expect("the writer fills its buffer");
                match writer.poll_write_from(cx, tcp) {
                    Poll::Ready(Ok(Some(0))) => {
                        self.eof = true;
                        continue;
                    }
                    Poll::Ready(Ok(Some(read))) => {
                        self.total += read as u64;
                        self.unflushed = true;
                        continue;
                    }
                    Poll::Ready(Ok(None)) => return self.idle(cx, to),
                    Poll::Ready(Err(error)) => return Err(error),
                    Poll::Pending => return Ok(Step::Pending),
                }
            }
            // The writer's frame limit takes precedence; otherwise fit the reader's whole
            // frame, avoiding several socket writes for one decrypted chunk.
            let size = to
                .copy_buffer_size()
                .or_else(|| from.copy_buffer_size())
                .unwrap_or(16 * 1024)
                .clamp(1, 320 * 1024);
            let pool = if size > 256 * 1024 {
                jumbo_stream_pool()
            } else if size > 64 * 1024 {
                huge_stream_pool()
            } else if size > 16 * 1024 {
                large_stream_pool()
            } else {
                stream_pool()
            };
            let mut buf = pool.get();
            if path == Route::Owned {
                let WriteForm::Owned(writer) = to.write_form() else {
                    unreachable!("the writer takes buffers whole")
                };
                buf.reset(writer.headroom());
            }
            let size = size.min(buf.tailroom());
            if let Route::Ranges(out) = path {
                let polled = match from.read_form().unless_spliced() {
                    ReadForm::Ranges(reader) => Some(reader.poll_read_ranges(
                        cx,
                        &mut buf.spare_mut()[..size],
                        &mut self.ranges,
                    )),
                    _ => None,
                };
                match polled {
                    Some(Poll::Ready(used)) => {
                        let used = used?;
                        if used == 0 {
                            self.eof = true;
                        }
                        buf.commit(used);
                        self.ranges.retain(|range| range.start < range.end);
                        if !self.ranges.is_empty() {
                            self.pending = Some(buf);
                            self.out = out;
                        }
                        continue;
                    }
                    Some(Poll::Pending) => return self.idle(cx, to),
                    None => path = route(Reads::Copy, writer, false),
                }
            }
            let mut read = ReadBuf::new(&mut buf.spare_mut()[..size]);
            match Pin::new(&mut *from).poll_read(cx, &mut read) {
                Poll::Ready(result) => result?,
                // The read buffer goes back to the pool here.
                Poll::Pending => return self.idle(cx, to),
            }
            let received = read.filled().len();
            if received == 0 {
                self.eof = true;
            } else {
                buf.commit(received);
                match path {
                    Route::Owned => self.owned = Some(buf),
                    Route::Own(out) => {
                        self.pending = Some(buf);
                        self.out = out;
                    }
                    path => unreachable!("{path:?} is not read into a buffer of the relay's"),
                }
            }
        }
    }

    /// Finishes the previous read before selecting a new path. Offsets and buffers stay
    /// here across a pending write so a partial write cannot repeat or skip bytes.
    fn poll_drain(&mut self, cx: &mut Context<'_>, to: &mut Stream) -> Poll<io::Result<()>> {
        if self.shared.is_none()
            && self.out == Out::Zerocopy
            && let Some(pending) = &self.pending
            && let Stream::Tcp(tcp) = &*to
        {
            let held = if self.ranges.is_empty() {
                pending.len()
            } else {
                self.ranges.iter().map(|range| range.len()).sum()
            };
            if held >= MIN_WRITE && self.zerocopy.prepare(tcp) {
                let pending = self.pending.take().expect("checked above");
                if self.ranges.is_empty() {
                    self.ranges.push(0..pending.len());
                }
                self.shared = Some(Arc::new(pending));
            }
        }
        if let Some(owner) = &self.shared {
            let Stream::Tcp(tcp) = &*to else {
                return Poll::Ready(Err(io::Error::other("zerocopy target changed")));
            };
            while !self.ranges.is_empty() {
                let (zerocopy, ranges) = (&mut self.zerocopy, &self.ranges);
                let polled = self.writable.poll_tcp(cx, tcp, |fd| {
                    let ranges = &ranges[..ranges.len().min(MAX_SLICES)];
                    let held: usize = ranges.iter().map(|range| range.len()).sum();
                    if held >= MIN_WRITE && zerocopy.prepare(tcp) {
                        let owner = HeldRanges(Arc::clone(owner), ranges.to_vec());
                        match zerocopy.send_tcp_owned(tcp, owner) {
                            Err(e)
                                if !matches!(
                                    e.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                                ) => {}
                            result => return result,
                        }
                    }
                    let mut iov = [io::IoSlice::new(&[]); MAX_SLICES];
                    for (slot, range) in iov.iter_mut().zip(ranges) {
                        *slot = io::IoSlice::new(&owner[range.clone()]);
                    }
                    zerocopy::writev(fd, &iov[..ranges.len()])
                });
                let written = match polled {
                    Poll::Ready(written) => written?,
                    Poll::Pending => return Poll::Pending,
                };
                if written == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.total += written as u64;
                self.unflushed = true;
                advance(&mut self.ranges, written);
            }
            self.shared = None;
        }
        if !self.ranges.is_empty() {
            let pending = self
                .pending
                .as_ref()
                .expect("ranges lie in the pending buffer");
            while !self.ranges.is_empty() {
                let mut iov = [io::IoSlice::new(&[]); RECEIVED_PIECES];
                let count = self.ranges.len().min(RECEIVED_PIECES);
                for (slot, range) in iov.iter_mut().zip(&self.ranges) {
                    *slot = io::IoSlice::new(&pending[range.clone()]);
                }
                let polled = poll_send(&mut self.writable, cx, to, self.out, &iov[..count]);
                let written = match polled {
                    Poll::Ready(written) => written?,
                    Poll::Pending => return Poll::Pending,
                };
                if written == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.total += written as u64;
                self.unflushed = true;
                advance(&mut self.ranges, written);
            }
            self.pending = None;
        }
        if let Some(pending) = &mut self.pending {
            while !pending.is_empty() {
                let polled = poll_send(
                    &mut self.writable,
                    cx,
                    to,
                    self.out,
                    &[io::IoSlice::new(pending)],
                );
                let written = match polled {
                    Poll::Ready(written) => written?,
                    Poll::Pending => return Poll::Pending,
                };
                if written == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                pending.advance(written);
                self.total += written as u64;
                self.unflushed = true;
            }
            self.pending = None;
        }
        if let Some(len) = self.owned.as_ref().map(Buf::len) {
            let polled = match to.write_form() {
                WriteForm::Owned(writer) => writer.poll_write_owned(cx, &mut self.owned),
                _ => Poll::Ready(Err(io::ErrorKind::Unsupported.into())),
            };
            match polled {
                Poll::Ready(result) => result?,
                Poll::Pending => return Poll::Pending,
            }
            if self.owned.is_some() {
                return Poll::Ready(Err(io::Error::other(
                    "a completed owned write left its buffer",
                )));
            }
            self.total += len as u64;
            self.unflushed = true;
        }
        while !self.received.is_empty() {
            let mut iov = [io::IoSlice::new(&[]); RECEIVED_PIECES];
            let mut count = 0;
            for piece in self.received.iter().take(RECEIVED_PIECES) {
                iov[count] = io::IoSlice::new(piece);
                count += 1;
            }
            let polled = match (self.out, &*to) {
                (Out::Zerocopy, Stream::Tcp(tcp)) => {
                    let (zerocopy, received) = (&mut self.zerocopy, &self.received);
                    let held: usize = iov[..count].iter().map(|piece| piece.len()).sum();
                    self.writable.poll_tcp(cx, tcp, |fd| {
                        if held >= MIN_WRITE && zerocopy.prepare(tcp) {
                            let owner = HeldPieces(received.iter().take(count).cloned().collect());
                            match zerocopy.send_tcp_owned(tcp, owner) {
                                Err(e)
                                    if !matches!(
                                        e.kind(),
                                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                                    ) => {}
                                result => return result,
                            }
                        }
                        zerocopy::writev(fd, &iov[..count])
                    })
                }
                _ => poll_send(&mut self.writable, cx, to, self.out, &iov[..count]),
            };
            let written = match polled {
                Poll::Ready(written) => written?,
                Poll::Pending => return Poll::Pending,
            };
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.total += written as u64;
            self.unflushed = true;
            let mut left = written;
            while left > 0 {
                let front = self
                    .received
                    .front_mut()
                    .expect("written bytes were queued");
                if front.len() <= left {
                    left -= front.len();
                    self.received.pop_front();
                } else {
                    bytes::Buf::advance(front, left);
                    left = 0;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Nothing to read for now: what was written must not wait in the writer's buffer meanwhile.
    fn idle(&mut self, cx: &mut Context<'_>, to: &mut Stream) -> io::Result<Step> {
        if self.received.capacity() != 0 {
            // An idle connection keeps no queue, as it keeps no buffer.
            self.received = std::collections::VecDeque::new();
        }
        if self.ranges.capacity() != 0 {
            self.ranges = Vec::new();
        }
        if self.awaits_payload && !self.unflushed && self.total == 0 {
            let timer = self
                .payload_timer
                .get_or_insert_with(|| Box::pin(sleep(PAYLOAD_TIMEOUT)));
            if timer.as_mut().poll(cx).is_pending() {
                return Ok(Step::Pending);
            }
            self.unflushed = true;
        }
        self.awaits_payload = false;
        self.payload_timer = None;
        if self.unflushed {
            if poll_unpend(Pin::new(&mut *to).poll_flush(cx))?.is_pending() {
                return Ok(Step::Pending);
            }
            self.unflushed = false;
        }
        Ok(Step::Pending)
    }
}

fn poll_unpend(poll: Poll<io::Result<()>>) -> io::Result<Poll<()>> {
    match poll {
        Poll::Ready(result) => result.map(Poll::Ready),
        Poll::Pending => Ok(Poll::Pending),
    }
}

#[derive(Default)]
struct Direction {
    pending: Option<(Buf, Destination)>,
    unflushed: bool,
    total: u64,
    recv_failed: bool,
    send_failed: bool,
}

impl Direction {
    /// Moves packets until the source has none or the destination is full; tells whether any
    /// moved.
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut dyn PacketConn,
        to: &mut dyn PacketConn,
    ) -> io::Result<bool> {
        to.enable_batching();
        let mut moved = false;
        // Receiving spends tokio's cooperative budget, so this loop yields on its own.
        loop {
            if self.pending.is_none() {
                match from.poll_recv(cx) {
                    Poll::Ready(Ok(packet)) => self.pending = Some(packet),
                    Poll::Ready(Err(error)) => {
                        self.recv_failed = true;
                        return Err(error);
                    }
                    Poll::Pending => {
                        if self.unflushed
                            && poll_unpend(to.poll_flush(cx))
                                .inspect_err(|_| self.send_failed = true)?
                                .is_ready()
                        {
                            self.unflushed = false;
                        }
                        return Ok(moved);
                    }
                }
            }
            match to.poll_send_ready(cx) {
                Poll::Ready(ready) => ready.inspect_err(|_| self.send_failed = true)?,
                Poll::Pending => return Ok(moved),
            }
            let Some((packet, destination)) = self.pending.take() else {
                unreachable!()
            };
            // A datagram that cannot be sent is lost, as on the network; the flow goes on.
            let size = packet.len();
            if to.send(packet, &destination).is_ok() {
                self.total += size as u64;
            }
            self.unflushed = true;
            moved = true;
        }
    }
}

/// The outbound side of a packet flow that a reload may move to another outbound: the flow keeps
/// its NAT entry and its connection to the client, and only where it sends changes. A stream
/// cannot be moved that way, so only packet flows do.
type Switch = (
    Arc<dyn Outbound>,
    BoxFuture<'static, io::Result<Box<dyn PacketConn>>>,
);

pub struct Moved {
    pub outbound: Arc<dyn Outbound>,
    pub remote: Box<dyn PacketConn>,
    /// The outbounds a reload hands over.
    pub moves: ours_tracker::RedirectReceiver,
    /// A move that is opening its connection, and the outbound it opens.
    switching: Option<Switch>,
    metadata: Arc<Metadata>,
    batching: bool,
}

impl Moved {
    pub fn new(
        outbound: Arc<dyn Outbound>,
        remote: Box<dyn PacketConn>,
        moves: ours_tracker::RedirectReceiver,
        metadata: Arc<Metadata>,
    ) -> Self {
        Moved {
            outbound,
            remote,
            moves,
            switching: None,
            metadata,
            batching: false,
        }
    }

    /// Opens the connection of a handed-over outbound, when one came; the flow keeps sending
    /// through the old one until it is open.
    fn poll_move(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Ready(Some(outbound)) = self.moves.poll_recv(cx) {
            let metadata = Arc::clone(&self.metadata);
            let opening = Arc::clone(&outbound);
            self.switching = Some((
                outbound,
                Box::pin(async move { opening.connect_packet(&metadata).await }),
            ));
        }
        if let Some((outbound, open)) = &mut self.switching {
            let Poll::Ready(opened) = open.as_mut().poll(cx) else {
                return Poll::Ready(Ok(()));
            };
            let mut opened = opened?;
            if self.batching {
                opened.enable_batching();
            }
            info!(
                "[{}] packet connection moved to outbound/{}[{}]",
                self.metadata.id,
                outbound.kind(),
                outbound.tag()
            );
            self.remote = opened;
            self.outbound = Arc::clone(outbound);
            self.switching = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl PacketConn for Moved {
    fn enable_batching(&mut self) {
        self.batching = true;
        self.remote.enable_batching();
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        self.remote.poll_recv(cx)
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.remote.poll_send_ready(cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.remote.poll_flush(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        let destination = if self.metadata.udp_connect {
            &self.metadata.destination
        } else {
            destination
        };
        self.remote.send(packet, destination)
    }
}

/// How a relayed packet flow ended.
pub struct PacketEnded {
    /// Bytes sent to the outbound side.
    pub up: u64,
    /// Bytes sent back to the inbound side.
    pub down: u64,
    /// The error is the outbound side's failing: over a connection, its server closing it.
    pub outbound_failed: bool,
    pub error: Option<io::Error>,
    /// The outbound the flow ended on, which a reload may have moved it to.
    pub outbound: Arc<dyn Outbound>,
}

/// Relays packets both ways until either side fails or no packet has moved for `idle`, telling
/// how much moved each way and which side failed.
pub async fn relay_packet_ended(
    mut inbound: Box<dyn PacketConn>,
    mut outbound: Moved,
    idle: Duration,
    counters: Option<Arc<ours_tracker::observe::Counters>>,
) -> PacketEnded {
    let mut up = Direction::default();
    let mut down = Direction::default();
    let mut idle_until = Instant::now() + idle;
    let timer = tokio::time::sleep_until(idle_until);
    tokio::pin!(timer);
    let mut activity = Activity::here();
    let error = poll_fn(|cx| {
        // A reload moves the flow here, between one round of packets and the next.
        ready!(outbound.poll_move(cx))?;
        let moved_up = up.poll(cx, inbound.as_mut(), &mut outbound);
        let moved_down = down.poll(cx, &mut outbound, inbound.as_mut());
        activity.moved(up.total + down.total);
        if let Some(counters) = &counters {
            counters.set(up.total, down.total);
        }
        let (moved_up, moved_down) = (moved_up?, moved_down?);
        if moved_up || moved_down {
            idle_until = Instant::now() + idle;
        }
        ready!(timer.as_mut().poll(cx));
        // Register a new wakeup only when the previous deadline has fired.
        if idle_until > Instant::now() {
            timer.as_mut().reset(idle_until);
            ready!(timer.as_mut().poll(cx));
        }
        Poll::Ready(Ok(()))
    })
    .await
    .err();
    PacketEnded {
        up: up.total,
        down: down.total,
        outbound_failed: error.is_some() && (down.recv_failed || up.send_failed),
        error,
        outbound: outbound.outbound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    fn boxed(stream: DuplexStream) -> Stream {
        Stream::Boxed(Box::new(stream))
    }

    #[tokio::test(start_paused = true)]
    async fn write_failure_allows_a_bounded_drain_of_the_buffered_reply() {
        for read_reply in [true, false] {
            let (mut client, inbound) = duplex(4);
            let (outbound, mut server) = duplex(8);
            let mut relay = Box::pin(relay_stream_ended(
                boxed(inbound),
                boxed(outbound),
                None,
                HALF_CLOSE_TIMEOUT,
            ));
            server.write_all(b"response").await.unwrap();
            // The first poll can send four bytes and leaves the rest queued in the relay.
            poll_fn(|cx| {
                assert!(relay.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(server);
            client.write_all(b"more").await.unwrap();
            // The write to the server now fails while the client still has a full receive buffer.
            let started = Instant::now();
            poll_fn(|cx| {
                assert!(relay.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;

            let ended = if read_reply {
                let (ended, received) = tokio::join!(relay, async {
                    let mut received = Vec::new();
                    client.read_to_end(&mut received).await.unwrap();
                    received
                });
                assert_eq!(received, b"response");
                assert_eq!(ended.down, 8);
                ended
            } else {
                let ended = relay.await;
                assert_eq!(started.elapsed(), ERROR_DRAIN_TIMEOUT);
                assert_eq!(ended.down, 4);
                ended
            };
            assert_eq!(ended.error.unwrap().kind(), io::ErrorKind::BrokenPipe);
        }
    }

    #[tokio::test]
    async fn owned_large_copy_to_tcp_preserves_half_close_and_payload() {
        let (mut client, inbound) = duplex(64 * 1024);
        let (outbound, mut server) = tcp_pair().await;
        let relay = ours_api::task::spawn(relay_stream(boxed(inbound), Stream::Tcp(outbound)));
        let request: Vec<u8> = (0..512_000u32).map(|n| n as u8).collect();
        let expected = request.clone();
        let client_job = ours_api::task::spawn(async move {
            client.write_all(&request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        });
        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, expected);
        server.write_all(&received).await.unwrap();
        server.shutdown().await.unwrap();
        assert_eq!(client_job.await.unwrap(), expected);
        assert_eq!(relay.await.unwrap().unwrap(), (512_000, 512_000));
    }

    /// A server that hangs up on the request is told apart from a client that is done.
    #[tokio::test]
    async fn the_side_that_closes_first_is_reported() {
        let (mut client, inbound) = duplex(64);
        let (outbound, mut server) = duplex(64);
        let relay = ours_api::task::spawn(relay_stream_ended(
            boxed(inbound),
            boxed(outbound),
            None,
            Duration::from_millis(300),
        ));
        client.write_all(b"request").await.unwrap();
        let mut request = [0u8; 7];
        server.read_exact(&mut request).await.unwrap();
        drop(server);
        assert_eq!(
            client.read(&mut request).await.unwrap(),
            0,
            "the client sees the close"
        );
        drop(client);
        let ended = relay.await.unwrap();
        assert!(ended.error.is_none(), "{ended:?}");
        assert_eq!(
            (ended.up, ended.down, ended.outbound_hung_up),
            (7, 0, true),
            "{ended:?}"
        );

        let (mut client, inbound) = duplex(64);
        let (outbound, mut server) = duplex(64);
        let relay = ours_api::task::spawn(relay_stream_ended(
            boxed(inbound),
            boxed(outbound),
            None,
            Duration::from_millis(300),
        ));
        client.write_all(b"request").await.unwrap();
        server.read_exact(&mut request).await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(
            server.read(&mut request).await.unwrap(),
            0,
            "the FIN reaches the server"
        );
        drop(server);
        let ended = relay.await.unwrap();
        assert_eq!(
            (ended.up, ended.down, ended.outbound_hung_up),
            (7, 0, false),
            "{ended:?}"
        );

        // A target that ends without a word while the client goes on sending did not hang up.
        let (mut client, inbound) = duplex(64);
        let (outbound, server) = duplex(64);
        let relay = ours_api::task::spawn(relay_stream_ended(
            boxed(inbound),
            boxed(outbound),
            None,
            Duration::from_millis(300),
        ));
        let (mut server_read, mut server_write) = tokio::io::split(server);
        server_write.shutdown().await.unwrap();
        assert_eq!(client.read(&mut request).await.unwrap(), 0);
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut uploaded = Vec::new();
        server_read.read_to_end(&mut uploaded).await.unwrap();
        assert_eq!(uploaded, b"request");
        drop((server_read, server_write));
        let ended = relay.await.unwrap();
        assert!(ended.error.is_none(), "{ended:?}");
        assert_eq!(
            (ended.up, ended.down, ended.outbound_hung_up),
            (7, 0, false),
            "{ended:?}"
        );
    }

    #[tokio::test]
    async fn a_half_closed_connection_closes_once_the_other_way_idles() {
        let (mut client, inbound) = duplex(64);
        let (outbound, mut server) = duplex(64);
        let relay = ours_api::task::spawn(async move {
            let ended = relay_stream_ended(
                boxed(inbound),
                boxed(outbound),
                None,
                Duration::from_millis(300),
            )
            .await;
            ended.error.map_or(Ok((ended.up, ended.down)), Err)
        });
        client.shutdown().await.unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(
            server.read(&mut byte).await.unwrap(),
            0,
            "the FIN reaches the server"
        );
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            server.write_all(b"x").await.unwrap();
            client.read_exact(&mut byte).await.unwrap();
        }
        assert!(!relay.is_finished(), "the other way still moves");
        let relayed = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("closed once idle")
            .unwrap()
            .unwrap();
        assert_eq!(relayed, (0, 3));
        assert_eq!(
            client.read(&mut byte).await.unwrap(),
            0,
            "the client sees the close"
        );
    }

    #[tokio::test]
    async fn copies_both_ways_with_half_close_and_keeps_no_buffer_when_idle() {
        let (mut client, inbound) = duplex(1024);
        let (outbound, mut server) = duplex(1024);
        let relay = ours_api::task::spawn(relay_stream(boxed(inbound), boxed(outbound)));

        let request: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        let (_, received) = tokio::join!(
            async {
                client.write_all(&request).await.unwrap();
                client.shutdown().await.unwrap();
            },
            async {
                let mut received = vec![0; request.len()];
                server.read_exact(&mut received).await.unwrap();
                received
            }
        );
        assert!(received == request, "request arrived intact");

        tokio::task::yield_now().await;
        assert_eq!(stream_pool().in_use(), 0, "an idle relay holds no buffer");

        server.write_all(b"response").await.unwrap();
        server.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response");
        assert_eq!(relay.await.unwrap().unwrap(), (200_000, 8));
    }

    /// An outbound that sends its request with the first data, or at flush.
    struct HoldsRequest {
        inner: DuplexStream,
        request: Option<&'static [u8]>,
    }

    impl HoldsRequest {
        fn poll_request(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            while let Some(request) = self.request {
                let written = ready!(Pin::new(&mut self.inner).poll_write(cx, request))?;
                self.request = Some(&request[written..]).filter(|rest| !rest.is_empty());
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for HoldsRequest {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for HoldsRequest {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            ready!(this.poll_request(cx))?;
            Pin::new(&mut this.inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            ready!(this.poll_request(cx))?;
            Pin::new(&mut this.inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            ready!(this.poll_request(cx))?;
            Pin::new(&mut this.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_speaks_first_gets_the_request_of_a_silent_client() {
        let (mut client, inbound) = duplex(1024);
        let (outbound, mut server) = duplex(1024);
        let outbound = Stream::Boxed(Box::new(HoldsRequest {
            inner: outbound,
            request: Some(b"request"),
        }));
        let _relay = ours_api::task::spawn(relay_stream(boxed(inbound), outbound));

        let started = Instant::now();
        let mut request = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut request))
            .await
            .expect("the request is sent")
            .unwrap();
        assert_eq!(&request, b"request");
        assert_eq!(
            started.elapsed(),
            PAYLOAD_TIMEOUT,
            "the request waits for the client's data that long"
        );

        server.write_all(b"banner").await.unwrap();
        let mut banner = [0u8; 6];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"banner");
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_speaks_first_sends_the_request_with_its_data() {
        let (mut client, inbound) = duplex(1024);
        let (outbound, mut server) = duplex(1024);
        let outbound = Stream::Boxed(Box::new(HoldsRequest {
            inner: outbound,
            request: Some(b"request"),
        }));
        let _relay = ours_api::task::spawn(relay_stream(boxed(inbound), outbound));

        let started = Instant::now();
        client.write_all(b"hello").await.unwrap();
        let mut received = [0u8; 12];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"requesthello");
        assert!(
            started.elapsed() < PAYLOAD_TIMEOUT,
            "took {:?}",
            started.elapsed()
        );
    }

    async fn tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (accepted, connected) = tokio::join!(
            listener.accept(),
            tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        );
        (accepted.unwrap().0, connected.unwrap())
    }

    #[cfg(feature = "unstable-ktls")]
    fn tls_data(name: &str) -> String {
        std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../modules/system/tls/tests/data")
                .join(name),
        )
        .unwrap()
    }

    /// A plain client, spliced into a connection whose TLS the kernel handles, to a TLS server
    /// that asks for a key update midway where the kernel can take one; then both close.
    #[tokio::test]
    #[cfg(feature = "unstable-ktls")]
    async fn splices_into_kernel_tls() {
        echo_through_tls(true).await;
    }

    /// As `splices_into_kernel_tls` with TLS in the process: records are sealed and opened in
    /// batches, sealed where TCP was read into them and opened ones written out from where they
    /// lie.
    #[tokio::test]
    #[cfg(feature = "unstable-ktls")]
    async fn copies_through_tls_in_the_process() {
        echo_through_tls(false).await;
    }

    #[cfg(feature = "unstable-ktls")]
    async fn echo_through_tls(kernel: bool) {
        use ours_codec::types::Listable;
        use ours_tls_options::{InboundTLSOptions, Ktls, OutboundTLSOptions, OutboundUTLSOptions};
        let server = ours_mod_tls::Server::new(&InboundTLSOptions {
            certificate: Listable(vec![tls_data("server.pem")]),
            key: Listable(vec![tls_data("server.key")]),
            ..Default::default()
        })
        .unwrap();
        let client = ours_mod_tls::Client::new(
            &OutboundTLSOptions {
                server_name: "example.com".to_string(),
                certificate: Listable(vec![tls_data("ca.pem")]),
                utls: Some(OutboundUTLSOptions {
                    fingerprint: "chrome".to_string(),
                }),
                ktls: Ktls {
                    tx: kernel,
                    rx: kernel,
                },
                ..Default::default()
            },
            "",
            &ours_mod_tls::Certificates::new(None).unwrap(),
        )
        .unwrap();
        // Before Linux 6.14 the kernel keeps its first keys and the connection fails at a
        // KeyUpdate (ours-tls13 `kernel_rekey`); `OURS_KERNEL_TLS_NO_REKEY` stands in for that.
        let rekey = !kernel
            || std::env::var_os("OURS_KERNEL_TLS_NO_REKEY").is_none()
                && ours_ktls_sys::supports_key_update();
        let (far, near) = tcp_pair().await;
        let size = 4 * 1024 * 1024;
        let serving = ours_api::task::spawn(async move {
            let stream = server.accept(far).await.unwrap();
            let ours_mod_tls::ServerStream::Rustls(mut stream) = stream else {
                panic!("rustls")
            };
            stream.write_all(b"hello").await.unwrap();
            let mut received = Vec::new();
            let mut buf = vec![0u8; 65536];
            let mut updated = false;
            loop {
                let read = stream.read(&mut buf).await.unwrap();
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..read]);
                stream.write_all(&buf[..read]).await.unwrap();
                if !updated && rekey && received.len() > size / 2 {
                    stream.get_mut().1.refresh_traffic_keys().unwrap();
                    updated = true;
                }
            }
            stream.shutdown().await.unwrap();
            received.len()
        });
        let tls = match client.connect(near).await.unwrap() {
            stream if kernel => stream.into_kernel().ok().expect("kernel both ways"),
            ours_mod_tls::ClientStream::Own(stream) => stream,
            _ => panic!("TLS 1.3 of our own"),
        };
        let mut tls: Box<dyn ours_api::stream::Splice> = tls;
        let mut greeting = vec![0; 5];
        tls.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, b"hello");
        // Sniffing reads from the erased stream, then hands the bytes back to the relay.
        tls.put_back(greeting);
        let mut outbound = Stream::Spliced(tls);
        assert_eq!(outbound.read_form().side().is_some(), kernel);
        assert_eq!(outbound.write_form().side().is_some(), kernel);
        assert_eq!(
            matches!(outbound.write_form(), WriteForm::Records(_)),
            !kernel
        );

        let (mut user, inbound) = tcp_pair().await;
        let relaying = ours_api::task::spawn(relay_stream(Stream::Tcp(inbound), outbound));
        let request: Vec<u8> = (0..size as u32).map(|i| (i * 7 + i / 4093) as u8).collect();
        let expected = request.clone();
        let (mut reader, mut writer) = user.split();
        let (_, received) = tokio::join!(
            async {
                writer.write_all(&request).await.unwrap();
                writer.shutdown().await.unwrap();
            },
            async {
                let mut received = Vec::new();
                reader.read_to_end(&mut received).await.unwrap();
                received
            }
        );
        assert_eq!(
            serving.await.unwrap(),
            size,
            "the server read to close_notify"
        );
        assert!(
            received[..5] == *b"hello" && received[5..] == expected[..],
            "echo differs"
        );
        assert_eq!(
            relaying.await.unwrap().unwrap(),
            (size as u64, size as u64 + 5)
        );
    }
}

#[cfg(test)]
mod packet_flush_tests {
    use super::*;
    struct Source(bool, Option<Instant>);
    impl PacketConn for Source {
        fn poll_recv(&mut self, _: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
            if self.1.is_some_and(|at| Instant::now() < at) {
                return Poll::Pending;
            }
            if std::mem::take(&mut self.0) {
                let mut packet = ours_bufpool::packet_buf(1);
                packet.extend_from_slice(b"x").unwrap();
                Poll::Ready(Ok((
                    packet,
                    Destination::Socket("127.0.0.1:1".parse().unwrap()),
                )))
            } else {
                Poll::Pending
            }
        }
        fn poll_send_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn send(&mut self, _: Buf, _: &Destination) -> io::Result<()> {
            unreachable!()
        }
    }
    #[derive(Default)]
    struct Sink {
        queued: usize,
        flushes: usize,
    }
    impl PacketConn for Sink {
        fn poll_recv(&mut self, _: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
            Poll::Pending
        }
        fn poll_send_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn send(&mut self, _: Buf, _: &Destination) -> io::Result<()> {
            self.queued += 1;
            Ok(())
        }
        fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            if self.flushes == 1 {
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                self.queued = 0;
                Poll::Ready(Ok(()))
            }
        }
    }
    #[tokio::test]
    async fn a_pending_packet_flush_is_retried_without_new_input() {
        let mut source = Source(true, None);
        let mut sink = Sink::default();
        let mut direction = Direction::default();
        std::future::poll_fn(|cx| {
            direction.poll(cx, &mut source, &mut sink)?;
            if sink.queued == 0 {
                Poll::Ready(Ok::<_, io::Error>(()))
            } else {
                Poll::Pending
            }
        })
        .await
        .unwrap();
        assert_eq!(sink.flushes, 2);
    }

    struct Closed;
    impl PacketConn for Closed {
        fn poll_recv(&mut self, _: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
            Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
        }
        fn poll_send_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn send(&mut self, _: Buf, _: &Destination) -> io::Result<()> {
            Ok(())
        }
    }

    struct Proxy;
    impl Outbound for Proxy {
        fn kind(&self) -> &'static str {
            "trojan"
        }
        fn tag(&self) -> &str {
            "proxy"
        }
        fn connect_stream<'a>(&'a self, _: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
            unreachable!()
        }
        fn connect_packet<'a>(
            &'a self,
            _: &'a Metadata,
        ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
            unreachable!()
        }
    }

    fn through(remote: Box<dyn PacketConn>) -> Moved {
        let metadata = Metadata::new(
            "in".into(),
            "socks",
            ours_api::session::Network::Udp,
            "127.0.0.1:1000".parse().unwrap(),
            Destination::Socket("127.0.0.1:53".parse().unwrap()),
        );
        Moved::new(
            Arc::new(Proxy),
            remote,
            ours_tracker::Redirect::channel().1,
            Arc::new(metadata),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_packet_extends_the_idle_deadline() {
        let started = Instant::now();
        let packet_at = started + Duration::from_secs(4);
        let mut relay = Box::pin(relay_packet_ended(
            Box::new(Source(true, Some(packet_at))),
            through(Box::new(Sink::default())),
            Duration::from_secs(5),
            None,
        ));
        assert!(std::future::poll_fn(|cx| Poll::Ready(relay.as_mut().poll(cx).is_pending())).await);
        tokio::time::sleep_until(packet_at).await;
        assert!(std::future::poll_fn(|cx| Poll::Ready(relay.as_mut().poll(cx).is_pending())).await);

        let ended = relay.await;
        assert_eq!(Instant::now() - started, Duration::from_secs(9));
        assert!(ended.error.is_none());
        assert_eq!((ended.up, ended.down), (1, 0));
    }

    /// A server that closes the connection carrying a flow is told apart from a client that fails.
    #[tokio::test]
    async fn the_side_whose_packets_fail_is_reported() {
        let ended = relay_packet_ended(
            Box::new(Source(true, None)),
            through(Box::new(Closed)),
            Duration::from_secs(5),
            None,
        )
        .await;
        assert!(
            ended.error.is_some() && ended.outbound_failed,
            "the server closed: {:?}",
            ended.error
        );
        assert_eq!(
            (ended.up, ended.down, ended.outbound.tag()),
            (1, 0, "proxy")
        );
        let ended = relay_packet_ended(
            Box::new(Closed),
            through(Box::new(Sink::default())),
            Duration::from_secs(5),
            None,
        )
        .await;
        assert!(
            ended.error.is_some() && !ended.outbound_failed,
            "the client failed: {:?}",
            ended.error
        );
    }
}
