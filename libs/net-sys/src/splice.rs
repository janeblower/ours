//! TCP to TCP relay through pipes: data moves from socket to socket inside the kernel and never
//! enters the process. Either side may be TLS the kernel encrypts and decrypts (kTLS): its
//! records other than data are taken out of the way in the process.
//!
//! A pipe is made only once its direction has data, so an idle connection holds no pipe and no
//! descriptors for one. It starts at the kernel's default of 64 KiB and grows to 1 MiB, as Go
//! does for every splice, once the socket outlasts one call: a bulk transfer then needs far fewer
//! calls, while short exchanges never pay for the larger pipe. Only so many pipes in the process
//! are large at once.

use std::future::poll_fn;
use std::io;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Poll};

use rustix::pipe::{
    PipeFlags, SpliceFlags, fcntl_getpipe_size, fcntl_setpipe_size, pipe_with, splice,
};
use socket2::SockRef;
use tokio::io::Interest;
use tokio::net::TcpStream;

/// The size a busy pipe grows to; `fs.pipe-max-size` allows it by default.
const LARGE_PIPE: usize = 1 << 20;

/// Pipes grown at once in the process, at most [`MAX_GROWN`]: a full large pipe pins 1 MiB of
/// received pages, and an unprivileged user past `fs.pipe-user-pages-soft` (64 MiB of slots by
/// default) gets two-slot pipes for every new connection.
static GROWN: AtomicUsize = AtomicUsize::new(0);
const MAX_GROWN: usize = 32;

/// Relays both ways until both sides have closed; returns the bytes sent each way. A side that
/// reaches end of stream is passed on as a write shutdown of the other.
pub async fn relay(a: &TcpStream, b: &TcpStream) -> io::Result<(u64, u64)> {
    relay_sides(Side::Tcp(a), Side::Tcp(b)).await
}

/// A socket whose TLS records the kernel writes and reads, both ways; when a read is not
/// spliced, its records are opened in place.
#[cfg(feature = "unstable-ktls")]
pub trait KernelTls: Send + crate::stream::ReadRanges {
    fn socket(&self) -> &TcpStream;

    /// Splicing from the socket failed because the next record is not data: takes it in.
    fn poll_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Record>>;

    /// Ends the sending side: close_notify, then a write shutdown.
    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

/// What a record that was not spliced turned out to hold.
#[cfg(feature = "unstable-ktls")]
pub enum Record {
    /// Handled where it was read, such as a ticket or a key update.
    Handled,
    /// The peer is done sending.
    End,
    /// Data after all, to be sent on as it is.
    Data(Vec<u8>),
}

pub enum Side<'a> {
    Tcp(&'a TcpStream),
    #[cfg(feature = "unstable-ktls")]
    Tls(&'a mut dyn KernelTls),
}

impl Side<'_> {
    fn socket(&self) -> &TcpStream {
        match self {
            Side::Tcp(tcp) => tcp,
            #[cfg(feature = "unstable-ktls")]
            Side::Tls(tls) => tls.socket(),
        }
    }
}

/// As `relay`, between sides of either kind. What either side already decrypted goes first.
pub async fn relay_sides(mut a: Side<'_>, mut b: Side<'_>) -> io::Result<(u64, u64)> {
    relay_sides_after(&mut a, &mut b, Vec::new(), Vec::new()).await
}

/// As `relay_sides`, with `from_a` and `from_b` read from either side already and sent first.
pub async fn relay_sides_after(
    a: &mut Side<'_>,
    b: &mut Side<'_>,
    from_a: Vec<u8>,
    from_b: Vec<u8>,
) -> io::Result<(u64, u64)> {
    let mut up = Direction::new(from_a, 0, Default::default());
    let mut down = Direction::new(from_b, 0, Default::default());
    poll_fn(|cx| {
        let up_done = up.poll(cx, a, b)?;
        let down_done = down.poll(cx, b, a)?;
        if up_done.is_ready() && down_done.is_ready() {
            Poll::Ready(Ok((up.total, down.total)))
        } else {
            Poll::Pending
        }
    })
    .await
}

struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
    capacity: usize,
    grown: bool,
    /// The count of grown pipes this one is in, while it is large.
    counted: Option<&'static AtomicUsize>,
}

impl Drop for Pipe {
    fn drop(&mut self) {
        if let Some(count) = self.counted {
            count.fetch_sub(1, Relaxed);
        }
    }
}

impl Pipe {
    fn new() -> io::Result<Self> {
        let (read, write) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC)?;
        let capacity = fcntl_getpipe_size(&read)?;
        Ok(Pipe {
            read,
            write,
            capacity,
            grown: false,
            counted: None,
        })
    }

    /// Grows the pipe, once, if fewer than [`MAX_GROWN`] pipes are large. A refusal, such as the
    /// per-user limit on pipe memory, leaves it as it is.
    fn grow(&mut self) {
        self.resize_counted(&GROWN, LARGE_PIPE);
    }

    fn resize_counted(&mut self, count: &'static AtomicUsize, size: usize) {
        if self.grown {
            return;
        }
        self.grown = true;
        if count
            .try_update(Relaxed, Relaxed, |n| (n < MAX_GROWN).then_some(n + 1))
            .is_err()
        {
            return;
        }
        match fcntl_setpipe_size(&self.write, size) {
            Ok(capacity) => {
                self.capacity = capacity;
                self.counted = Some(count);
            }
            Err(_) => {
                count.fetch_sub(1, Relaxed);
            }
        }
    }
}

/// One direction of a relay, for callers that move a direction to splice on its own.
#[derive(Default)]
pub struct Direction {
    pipe: Option<Pipe>,
    /// Bytes in the pipe not yet sent on.
    buffered: usize,
    /// The last read from the source found data and none has found it drained since.
    unread: bool,
    /// Bytes that came through the process, sent on before anything else.
    stash: Vec<u8>,
    total: u64,
    eof: bool,
    done: bool,
    writable: crate::zerocopy::Writable,
}

impl Direction {
    /// A direction that first sends `stash` and counts `total` bytes as sent already; it waits
    /// for the receiving socket by `writable`, which earlier writes to it may have learned from.
    pub fn new(stash: Vec<u8>, total: u64, writable: crate::zerocopy::Writable) -> Direction {
        Direction {
            stash,
            total,
            writable,
            ..Direction::default()
        }
    }

    /// Bytes sent so far.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Moves data until both the source ended and its end was passed on; ready then.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut Side<'_>,
        to: &mut Side<'_>,
    ) -> io::Result<Poll<()>> {
        self.poll_transfer(cx, Some(from), to)
    }

    /// Sends only data already taken from the source and then closes the destination's write side.
    pub fn poll_finish(&mut self, cx: &mut Context<'_>, to: &mut Side<'_>) -> io::Result<Poll<()>> {
        self.eof = true;
        self.poll_transfer(cx, None, to)
    }

    fn poll_transfer(
        &mut self,
        cx: &mut Context<'_>,
        mut from: Option<&mut Side<'_>>,
        to: &mut Side<'_>,
    ) -> io::Result<Poll<()>> {
        let flags = SpliceFlags::MOVE | SpliceFlags::NONBLOCK;
        // Between plain sockets each emptied pipe hands the turn to the next connection: one that
        // keeps splicing until the cooperative budget runs out holds a busy CPU long enough for the
        // other flows' ACKs to fall late, and their peers retransmit what already arrived. Kernel
        // TLS sides keep the longer turn, which measured faster for them.
        loop {
            if self.done {
                return Ok(Poll::Ready(()));
            }
            let out = to.socket();
            if !self.stash.is_empty() {
                let stash = &self.stash;
                match self.writable.poll_tcp(cx, out, |fd| {
                    rustix::net::send(fd, stash, rustix::net::SendFlags::DONTWAIT)
                        .map_err(io::Error::from)
                }) {
                    Poll::Ready(sent) => {
                        let sent = sent?;
                        if sent == 0 {
                            return Err(io::ErrorKind::WriteZero.into());
                        }
                        self.stash.drain(..sent);
                        self.total += sent as u64;
                    }
                    Poll::Pending => return Ok(Poll::Pending),
                }
            } else if self.buffered > 0 {
                let pipe = self.pipe.as_ref().expect("buffered data is in the pipe");
                let buffered = self.buffered;
                match self.writable.poll_tcp(cx, out, |fd| {
                    Ok(splice(&pipe.read, None, fd, None, buffered, flags)?)
                }) {
                    Poll::Pending => return Ok(Poll::Pending),
                    Poll::Ready(Ok(sent)) => {
                        if sent == 0 {
                            return Err(io::ErrorKind::WriteZero.into());
                        }
                        self.buffered -= sent;
                        self.total += sent as u64;
                        if self.buffered == 0
                            && matches!((from.as_deref(), &*to), (Some(Side::Tcp(_)), Side::Tcp(_)))
                        {
                            cx.waker().wake_by_ref();
                            return Ok(Poll::Pending);
                        }
                    }
                    Poll::Ready(Err(error)) => return Err(error),
                }
            } else if self.eof {
                match to {
                    Side::Tcp(tcp) => {
                        // The peer may already be gone; there is nothing left to tell it then.
                        let _ = SockRef::from(*tcp).shutdown(Shutdown::Write);
                    }
                    #[cfg(feature = "unstable-ktls")]
                    Side::Tls(tls) => match tls.poll_close(cx) {
                        Poll::Ready(_) => {}
                        Poll::Pending => return Ok(Poll::Pending),
                    },
                }
                self.done = true;
            } else {
                let from = from
                    .as_deref_mut()
                    .expect("transfer without a source is at EOF");
                let socket = from.socket();
                match socket.poll_read_ready(cx) {
                    Poll::Ready(ready) => ready?,
                    Poll::Pending => return Ok(Poll::Pending),
                }
                let pipe = match &mut self.pipe {
                    Some(pipe) => pipe,
                    pipe => pipe.insert(Pipe::new()?),
                };
                // Only an empty pipe is filled, so a would-block here means the socket is drained.
                match socket.try_io(Interest::READABLE, || {
                    Ok(splice(
                        socket,
                        None,
                        &pipe.write,
                        None,
                        pipe.capacity,
                        flags,
                    )?)
                }) {
                    Ok(0) => self.eof = true,
                    Ok(received) => {
                        // A pipe holds a page slot per segment, not only so many bytes: from a
                        // NIC that splits segments a 64 KiB pipe stops at ~23 KiB. Data still
                        // waiting at the next read shows the pipe, not the socket, was the limit.
                        if self.unread || received == pipe.capacity {
                            pipe.grow();
                        }
                        self.unread = true;
                        self.buffered = received;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => self.unread = false,
                    // kTLS refuses to splice a record that is not data.
                    #[cfg(feature = "unstable-ktls")]
                    Err(error)
                        if error.raw_os_error()
                            == Some(rustix::io::Errno::INVAL.raw_os_error()) =>
                    {
                        let Side::Tls(tls) = from else {
                            return Err(error);
                        };
                        match tls.poll_record(cx) {
                            Poll::Ready(Ok(Record::Handled)) => {}
                            Poll::Ready(Ok(Record::End)) => self.eof = true,
                            Poll::Ready(Ok(Record::Data(data))) => self.stash = data,
                            Poll::Ready(Err(error)) => return Err(error),
                            Poll::Pending => return Ok(Poll::Pending),
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connect = TcpStream::connect(listener.local_addr().unwrap());
        let (accepted, connected) = tokio::join!(listener.accept(), connect);
        (accepted.unwrap().0, connected.unwrap())
    }

    #[tokio::test]
    async fn finishing_a_direction_sends_the_stash_and_pipe_before_eof() {
        let (mut peer, outgoing) = pair().await;
        let pipe = Pipe::new().unwrap();
        assert_eq!(rustix::io::write(&pipe.write, b"pipe").unwrap(), 4);
        let mut direction = Direction::new(b"stash".to_vec(), 0, Default::default());
        direction.pipe = Some(pipe);
        direction.buffered = 4;
        let mut to = Side::Tcp(&outgoing);

        std::future::poll_fn(|cx| match direction.poll_finish(cx, &mut to) {
            Ok(done) => done.map(Ok),
            Err(error) => Poll::Ready(Err(error)),
        })
        .await
        .unwrap();
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"stashpipe");
        assert_eq!(direction.total(), 9);
    }

    #[tokio::test]
    async fn data_and_half_closes_pass_both_ways() {
        let (mut client, inbound) = pair().await;
        let (outbound, mut server) = pair().await;
        let relay = tokio::spawn(async move { relay(&inbound, &outbound).await });

        let request: Vec<u8> = (0..3_000_000u32).map(|i| i as u8).collect();
        let (_, received) = tokio::join!(
            async {
                client.write_all(&request).await.unwrap();
                client.shutdown().await.unwrap();
            },
            async {
                let mut received = Vec::new();
                server.read_to_end(&mut received).await.unwrap();
                received
            }
        );
        assert!(received == request, "request arrived intact");

        server.write_all(b"response").await.unwrap();
        server.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response");
        assert_eq!(relay.await.unwrap().unwrap(), (3_000_000, 8));
    }

    #[tokio::test]
    async fn a_pipe_grows_when_data_waits_at_the_next_read() {
        let (mut peer, incoming) = pair().await;
        let (outgoing, _sink) = pair().await;
        let mut direction = Direction::default();
        let (mut from, mut to) = (Side::Tcp(&incoming), Side::Tcp(&outgoing));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut step = |direction: &mut Direction| {
            let _ = direction.poll(&mut cx, &mut from, &mut to).unwrap();
        };
        let grown = |direction: &Direction| direction.pipe.as_ref().unwrap().grown;

        // Reads short of the capacity, each followed by a drained socket: an exchange.
        for _ in 0..2 {
            peer.write_all(&[7; 1000]).await.unwrap();
            incoming.readable().await.unwrap();
            step(&mut direction);
            step(&mut direction);
            assert!(!grown(&direction), "a drained socket keeps the small pipe");
        }
        // The next read finds data again before the socket drained.
        peer.write_all(&[7; 1000]).await.unwrap();
        incoming.readable().await.unwrap();
        step(&mut direction);
        peer.write_all(&[7; 1000]).await.unwrap();
        incoming.readable().await.unwrap();
        step(&mut direction);
        assert!(
            grown(&direction),
            "data waiting at the next read grows the pipe"
        );
        let pipe = direction.pipe.as_ref().unwrap();
        assert_eq!(pipe.capacity, fcntl_getpipe_size(&pipe.read).unwrap());
    }

    #[test]
    fn only_so_many_pipes_are_large_at_once() {
        // Resized to less than they have, which the kernel grants always: it bounds the pipe
        // memory of a user over all processes, and refuses more once others hold that much.
        let page = fcntl_setpipe_size(&Pipe::new().unwrap().write, 1).unwrap();
        let count: &'static AtomicUsize = Box::leak(Box::new(AtomicUsize::new(0)));
        let mut pipes: Vec<Pipe> = (0..MAX_GROWN + 1).map(|_| Pipe::new().unwrap()).collect();
        let resized = |pipe: &Pipe| fcntl_getpipe_size(&pipe.read).unwrap() == page;
        assert!(!pipes.iter().any(resized));
        for pipe in &mut pipes {
            pipe.resize_counted(count, page);
        }
        let large = pipes.iter().filter(|pipe| resized(pipe)).count();
        assert_eq!((large, count.load(Relaxed)), (MAX_GROWN, MAX_GROWN));
        assert!(
            !resized(&pipes[MAX_GROWN]),
            "the one past the limit stays small"
        );

        pipes.truncate(1);
        assert_eq!(
            count.load(Relaxed),
            1,
            "dropping a large pipe frees its place"
        );
        let mut more = Pipe::new().unwrap();
        more.resize_counted(count, page);
        assert!(resized(&more));
    }

    #[test]
    fn a_full_pipe_grows_once() {
        let mut pipe = Pipe::new().unwrap();
        let initial = pipe.capacity;
        pipe.grow();
        if pipe.capacity == initial {
            // Other processes hold all the pipe memory of the user: another is refused too.
            let other = Pipe::new().unwrap();
            assert!(fcntl_setpipe_size(&other.write, LARGE_PIPE).is_err());
        } else {
            assert_eq!(pipe.capacity, LARGE_PIPE);
        }
        assert_eq!(pipe.capacity, fcntl_getpipe_size(&pipe.read).unwrap());
    }
}
