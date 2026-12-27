//! An established TLS 1.3 connection: application data in records under the traffic keys, the
//! messages a server may send after the handshake (tickets, KeyUpdate), and close_notify.

use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use ours_bufpool::{Buf, BufPool};
use ours_net_sys::zerocopy;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::handshake::Done;
use super::record::{
    ALERT, APPLICATION_DATA, HANDSHAKE, HEADER, Keys, MAX_CIPHERTEXT, MAX_PLAINTEXT, TAG,
};

const NEW_SESSION_TICKET: u8 = 4;
const KEY_UPDATE: u8 = 24;
const CLOSE_NOTIFY: u8 = 0;
const USER_CANCELED: u8 = 90;
/// How many records one write seals at most before it returns.
const RECORDS_PER_WRITE: usize = 16;
/// TLS 1.3 ticket lifetime and age_add, then the length-prefixed nonce, ticket and extensions.
const MAX_TICKET_BODY: usize = 8 + 1 + 255 + 2 + 65535 + 2 + 65535;
/// Room for a regular write batch and one extra record of queued replies.
const MAX_QUEUED_BYTES: usize = (RECORDS_PER_WRITE + 1) * (HEADER + MAX_CIPHERTEXT);

/// A record's header and where its payload lies in the buffer.
pub type Record = ([u8; HEADER], Range<usize>);

/// Bytes read from the peer and not yet consumed; decrypted records are opened in place here.
#[derive(Default)]
pub struct Incoming {
    buf: Vec<u8>,
    start: usize,
    end: usize,
    /// `buf` is one of the [`MAX_LARGE`] read buffers of [`LARGE_READ`] bytes.
    large: bool,
}

/// Room a stream moving data reads into: several records, so one read takes in what arrived
/// since the last one instead of a record at a time.
const LARGE_READ: usize = 4 * (HEADER + MAX_CIPHERTEXT);
/// Large read buffers held at once in the process; past them a stream reads as during the
/// handshake. A peer that stops mid-record keeps its connection's buffer.
const MAX_LARGE: usize = 256;
static LARGE: AtomicUsize = AtomicUsize::new(0);

// A poll borrows scratch only until it returns, including Pending: idle connections must not
// each retain a TLS record buffer. The thread's cache in `ours_bufpool` keeps them bounded per
// worker, with room for one TX batch: a writer that flushes after every batch would otherwise
// get it from mmap and fault it in anew each time, as musl serves such sizes.

fn take_buffer(length: usize) -> Vec<u8> {
    let mut buffer = ours_bufpool::take_initialized(length);
    // A batch comes back initialized whole; a reader sizes its reads by the length.
    buffer.resize(length, 0);
    buffer
}

fn take_storage(capacity: usize) -> Vec<u8> {
    ours_bufpool::take_vec(capacity)
}

fn recycle_buffer(buffer: Vec<u8>) {
    let _ = ours_bufpool::recycle_vec(buffer);
}

/// Room a record of a [`Batch`] has in its slot beyond its own length, to start its plaintext at
/// the alignment of its source: musl's `memcpy` copies at a fraction of its speed between
/// addresses that differ modulo 8.
const SLACK: usize = 64;

/// Application data records, each sealed in a slot of its own and all sent with one `writev`.
/// The buffer stays initialized whole, so reads go into it as is.
#[derive(Default)]
struct Batch {
    /// The slots, a pool buffer whole: one left with the kernel by zerocopy goes back to its
    /// pool once the kernel is done with it, not when the batch is sent.
    buf: Option<Buf>,
    /// The writer's buffer whose records were sealed where it laid them out; sent instead of
    /// `buf` and dropped once sent.
    lent: Option<Buf>,
    /// `lent` or `buf` once left with the kernel by zerocopy, until the batch is sent.
    shared: Option<Arc<Buf>>,
    records: [Range<usize>; RECORDS_PER_WRITE],
    /// The records not yet sent whole: `records[next..count]`.
    next: usize,
    count: usize,
}

/// Batches of up to this many full records come from the smaller of the two pools.
const SMALL_BATCH: usize = 4;

fn small_batches() -> &'static BufPool {
    static POOL: OnceLock<BufPool> = OnceLock::new();
    POOL.get_or_init(|| BufPool::new(SMALL_BATCH * Batch::stride(MAX_PLAINTEXT), 0, 16))
}

fn large_batches() -> &'static BufPool {
    static POOL: OnceLock<BufPool> = OnceLock::new();
    POOL.get_or_init(|| BufPool::new(RECORDS_PER_WRITE * Batch::stride(MAX_PLAINTEXT), 0, 16))
}

impl Batch {
    fn stride(max: usize) -> usize {
        HEADER + max + 1 + TAG + SLACK
    }

    fn is_empty(&self) -> bool {
        self.next == self.count
    }

    fn bytes(&self) -> &[u8] {
        match (&self.shared, &self.lent, &self.buf) {
            (Some(shared), _, _) => shared,
            (None, Some(lent), _) => lent,
            (None, None, Some(buf)) => buf,
            (None, None, None) => &[],
        }
    }

    /// The slots, as [`Batch::reserve`] made room for.
    fn slots(&mut self) -> &mut [u8] {
        self.buf.as_deref_mut().unwrap_or_default()
    }

    /// The records not yet sent.
    fn unsent(&self) -> &[Range<usize>] {
        &self.records[self.next..self.count]
    }

    /// Makes room for `records` records of up to `max` bytes.
    fn reserve(&mut self, records: usize, max: usize) {
        let size = records * Self::stride(max);
        if self.buf.as_ref().is_none_or(|buf| buf.len() < size) {
            let pool = if size <= small_batches().capacity() {
                small_batches()
            } else {
                large_batches()
            };
            let mut buf = pool.get();
            buf.commit(buf.tailroom());
            self.buf = Some(buf);
        }
    }

    /// Where record `index` starts so that its plaintext byte `at` lies at `address` modulo
    /// [`SLACK`].
    fn place(&self, index: usize, max: usize, at: usize, address: usize) -> usize {
        let slot = index * Self::stride(max);
        let base = self.buf.as_deref().map_or(0, |buf| buf.as_ptr() as usize);
        let unplaced = base + slot + HEADER + at;
        slot + address.wrapping_sub(unplaced) % SLACK
    }

    fn sealed(&mut self, start: usize, length: usize) {
        self.records[self.count] = start..start + length;
        self.count += 1;
    }

    /// Leaves the buffer being sent with the kernel, which reads it until it reports the send
    /// complete; the next batch takes a new one.
    fn share(&mut self) -> Option<&Arc<Buf>> {
        if self.shared.is_none() {
            self.shared = self.lent.take().or_else(|| self.buf.take()).map(Arc::new);
        }
        self.shared.as_ref()
    }

    fn advance(&mut self, mut written: usize) {
        while written > 0 {
            let record = &mut self.records[self.next];
            let n = written.min(record.len());
            record.start += n;
            written -= n;
            if record.start == record.end {
                self.next += 1;
            }
        }
    }

    /// All records are sent.
    fn sent(&mut self) {
        self.next = 0;
        self.count = 0;
        self.lent = None;
        self.shared = None;
    }

    fn release(&mut self) {
        self.buf = None;
    }
}

/// Writes of a stream right on a plain TCP socket, `tcp` of what it runs over: batches of
/// [`zerocopy::MIN_WRITE`] bytes and more go by MSG_ZEROCOPY. Every write of the socket goes
/// through `writable` then, since a notice spoils the socket's own write readiness.
struct Zerocopy<S> {
    tcp: fn(&S) -> &TcpStream,
    cache: zerocopy::Cache,
    writable: zerocopy::Writable,
}

impl<S> Zerocopy<S> {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        io: &S,
        batch: &mut Batch,
    ) -> Poll<io::Result<usize>> {
        let tcp = (self.tcp)(io);
        let held: usize = batch.unsent().iter().map(|record| record.len()).sum();
        if held >= zerocopy::MIN_WRITE && self.cache.prepare(tcp) {
            batch.share();
        }
        let (cache, batch) = (&mut self.cache, &*batch);
        self.writable.poll_tcp(cx, tcp, |fd| {
            let records = batch.unsent();
            let bytes = batch.bytes();
            let mut iov = [io::IoSlice::new(&[]); RECORDS_PER_WRITE];
            for (slice, record) in iov.iter_mut().zip(records) {
                *slice = io::IoSlice::new(&bytes[record.clone()]);
            }
            let iov = &iov[..records.len()];
            match &batch.shared {
                Some(owner) => cache.send_or_writev(tcp, iov, || {
                    zerocopy::Ranges(Arc::clone(owner), records.to_vec())
                }),
                None => zerocopy::writev(fd, iov),
            }
        })
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, io: &S, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.writable.poll_tcp(cx, (self.tcp)(io), |fd| {
            zerocopy::writev(fd, &[io::IoSlice::new(buf)])
        })
    }
}

struct Scratch(Vec<u8>);

impl Scratch {
    fn new() -> Self {
        Self(take_buffer(MAX_PLAINTEXT + 1))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        recycle_buffer(std::mem::take(&mut self.0));
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        self.unmark_large();
    }
}

/// The header and payload length of the record at the front of `buf`, if all of it is there.
fn whole_record(buf: &[u8]) -> io::Result<Option<([u8; HEADER], usize)>> {
    let Some(&header) = buf.first_chunk::<HEADER>() else {
        return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if length > MAX_CIPHERTEXT {
        return Err(protocol("oversized record"));
    }
    Ok((buf.len() >= HEADER + length).then_some((header, length)))
}

/// Opens in place a record that came after the handshake: its type and plaintext length.
fn open_after_handshake(
    read: &mut Keys,
    header: [u8; HEADER],
    payload: &mut [u8],
) -> io::Result<(u8, usize)> {
    if header[0] != APPLICATION_DATA {
        return Err(protocol("unexpected record after the handshake"));
    }
    read.open(&header, payload)
        .map_err(|_| protocol("bad record MAC"))
}

impl Incoming {
    /// The next whole record: its header and where its payload lies in the buffer. An error for
    /// a record longer than any TLS 1.3 peer may send.
    pub fn take_record(&mut self) -> Result<Option<Record>, ()> {
        let Some((header, length)) = whole_record(&self.buf[self.start..self.end]).map_err(drop)?
        else {
            return Ok(None);
        };
        let payload = self.start + HEADER..self.start + HEADER + length;
        self.start = payload.end;
        Ok(Some((header, payload)))
    }

    pub fn payload(&mut self, range: Range<usize>) -> &mut [u8] {
        &mut self.buf[range]
    }

    /// Room to read into, after moving what is unread to the front: enough for the record that
    /// has begun, and some more. Consumed bytes, opened records among them, are dropped.
    pub fn spare(&mut self) -> &mut [u8] {
        // Room for two whole records at most, so one read can bring in more than one.
        self.room(4096, 2 * (HEADER + MAX_CIPHERTEXT))
    }

    /// [`Self::spare`] for a stream moving application data: [`LARGE_READ`] while the process
    /// has one to spare.
    fn spare_for_data(&mut self) -> &mut [u8] {
        if !self.large
            && self.buf.len() < LARGE_READ
            && LARGE
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                    (held < MAX_LARGE).then_some(held + 1)
                })
                .is_ok()
        {
            self.large = true;
        }
        match self.large {
            true => self.room(LARGE_READ, LARGE_READ),
            false => self.spare(),
        }
    }

    fn room(&mut self, first: usize, most: usize) -> &mut [u8] {
        if self.buf.is_empty() {
            self.buf = take_buffer(first);
        }
        if self.start > 0 {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        let needed = if self.end >= HEADER {
            HEADER + usize::from(u16::from_be_bytes([self.buf[3], self.buf[4]]))
        } else {
            HEADER
        };
        let wanted = needed.max((self.end + 4096).min(most));
        if self.buf.len() < wanted {
            self.buf.resize(wanted, 0);
        }
        &mut self.buf[self.end..]
    }

    pub fn filled(&mut self, read: usize) {
        self.end += read;
    }

    /// Moves what is unread to the front of `to`; returns how many bytes that was.
    fn move_into(&mut self, to: &mut [u8]) -> usize {
        let held = self.end - self.start;
        to[..held].copy_from_slice(&self.buf[self.start..self.end]);
        self.start = 0;
        self.end = 0;
        self.release_if_empty();
        held
    }

    /// Keeps `bytes`, a record cut off, until the rest of it arrives.
    fn keep(&mut self, bytes: &[u8]) {
        if self.buf.len() < HEADER + MAX_CIPHERTEXT {
            self.buf = take_buffer(HEADER + MAX_CIPHERTEXT);
        }
        self.buf[..bytes.len()].copy_from_slice(bytes);
        self.start = 0;
        self.end = bytes.len();
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    fn release_if_empty(&mut self) {
        if self.is_empty() {
            recycle_buffer(std::mem::take(&mut self.buf));
            self.start = 0;
            self.end = 0;
            self.unmark_large();
        }
    }

    fn unmark_large(&mut self) {
        if std::mem::take(&mut self.large) {
            LARGE.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// How many more bytes the record that has begun needs to be whole.
    #[cfg(feature = "unstable-ktls")]
    pub fn missing(&self) -> usize {
        let have = self.end - self.start;
        if have < HEADER {
            return HEADER - have;
        }
        let length = HEADER
            + usize::from(u16::from_be_bytes([
                self.buf[self.start + 3],
                self.buf[self.start + 4],
            ]));
        length.saturating_sub(have)
    }
}

pub struct TlsStream<S> {
    io: S,
    incoming: Incoming,
    read: Keys,
    write: Keys,
    /// The plaintext of the record being read, in `incoming`.
    plain: Range<usize>,
    /// Plaintext read before the kernel took over reading.
    pending: Vec<u8>,
    pending_at: usize,
    /// Handshake bytes after the handshake, not yet whole messages.
    messages: Vec<u8>,
    outgoing: Vec<u8>,
    /// Large writes, sent before `outgoing`.
    batch: Batch,
    /// Set when the stream runs right on a plain TCP socket.
    zerocopy: Option<Box<Zerocopy<S>>>,
    written: usize,
    /// The writer waiting for `outgoing` to drain. A read that sends takes over the socket's
    /// write-readiness registration, so it wakes the writer instead of leaving it asleep.
    write_waker: Option<Waker>,
    alpn: Option<Vec<u8>>,
    max_plaintext: usize,
    /// Whether the limit is the peer's, from record_size_limit: kernel TX cannot honour one.
    peer_limit: bool,
    read_closed: bool,
    write_closed: bool,
    verified: bool,
    kernel: Option<Kernel<S>>,
    /// Turns the server's tickets into ones to resume with.
    resumption: Option<crate::session::Resumption>,
}

/// The directions the kernel (kTLS) encrypts or decrypts, and how to reach it through the
/// socket.
pub struct Kernel<S> {
    pub tx: bool,
    pub rx: bool,
    pub ops: KernelOps<S>,
    /// Our KeyUpdate, which the kernel has yet to send.
    pub key_update_due: bool,
}

/// One decrypted record, or the part of it that fits: its type and its length.
pub type Recv<S> = fn(&S, &mut Context<'_>, &mut [u8]) -> Poll<io::Result<(u8, usize)>>;
/// One record of a type other than application data.
pub type SendRecord<S> = fn(&S, &mut Context<'_>, u8, &[u8]) -> Poll<io::Result<()>>;

/// What a socket under kTLS does beyond reading and writing data.
pub struct KernelOps<S> {
    pub recv: Recv<S>,
    pub send: SendRecord<S>,
    /// Hands the kernel new keys for sending (`true`) or receiving.
    pub install: fn(&S, bool, &Keys) -> io::Result<()>,
}

impl<S> TlsStream<S> {
    pub fn new(io: S, incoming: Incoming, done: Done) -> TlsStream<S> {
        TlsStream {
            io,
            incoming,
            read: done.read,
            write: done.write,
            plain: 0..0,
            pending: Vec::new(),
            pending_at: 0,
            messages: Vec::new(),
            outgoing: Vec::new(),
            batch: Batch::default(),
            zerocopy: None,
            written: 0,
            write_waker: None,
            alpn: done.alpn,
            max_plaintext: done.max_plaintext,
            peer_limit: done.peer_limit,
            read_closed: false,
            write_closed: false,
            verified: done.verified,
            kernel: None,
            resumption: done.resumption,
        }
    }

    /// A connection rustls set up, from its traffic keys, the plaintext it already read and the
    /// start of a record it read without the end.
    pub fn from_rustls(
        io: S,
        read: Keys,
        write: Keys,
        alpn: Option<Vec<u8>>,
        plaintext: Vec<u8>,
        unfinished: Vec<u8>,
    ) -> TlsStream<S> {
        let done = Done {
            read,
            write,
            alpn,
            max_plaintext: MAX_PLAINTEXT,
            peer_limit: false,
            verified: true,
            resumption: None,
        };
        let end = unfinished.len();
        let mut stream = TlsStream::new(
            io,
            Incoming {
                buf: unfinished,
                start: 0,
                end,
                large: false,
            },
            done,
        );
        stream.pending = plaintext;
        stream
    }

    /// Whether the peer set a record_size_limit smaller than the records kernel TX writes.
    pub fn peer_limit(&self) -> bool {
        self.peer_limit && self.max_plaintext < MAX_PLAINTEXT
    }

    /// The TLS 1.3 cipher suite agreed on.
    pub fn cipher_suite(&self) -> Option<u16> {
        Some(self.write.suite.id)
    }

    /// The protocol ALPN agreed on.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// False when REALITY was asked for and the server turned out not to be one.
    pub fn verified(&self) -> bool {
        self.verified
    }

    pub fn get_ref(&self) -> &S {
        &self.io
    }

    /// The stream under the TLS, for a protocol that only needed the handshake seen.
    pub fn into_inner(self) -> S {
        self.io
    }

    /// Whether the kernel encrypts what is sent and decrypts what is received.
    pub fn kernel(&self) -> (bool, bool) {
        self.kernel
            .as_ref()
            .map_or((false, false), |kernel| (kernel.tx, kernel.rx))
    }

    #[cfg(feature = "unstable-ktls")]
    pub fn parts_for_kernel(&mut self) -> (&S, &mut Incoming, &mut Keys, &mut Keys, usize) {
        (
            &self.io,
            &mut self.incoming,
            &mut self.read,
            &mut self.write,
            self.max_plaintext,
        )
    }

    #[cfg(feature = "unstable-ktls")]
    pub fn set_kernel(&mut self, kernel: Kernel<S>) {
        self.kernel = Some(kernel);
    }

    #[cfg(feature = "unstable-ktls")]
    pub fn kernel_mut(&mut self) -> Option<&mut Kernel<S>> {
        self.kernel.as_mut()
    }

    /// Has `data` read again before anything else.
    pub fn put_back(&mut self, mut data: Vec<u8>) {
        data.extend(self.take_pending());
        self.pending = data;
        self.pending_at = 0;
    }

    /// Plaintext already decrypted, to be read before anything else; for splicing, which reads
    /// from the socket past it.
    pub fn take_pending(&mut self) -> Vec<u8> {
        let mut taken = std::mem::take(&mut self.pending).split_off(self.pending_at);
        self.pending_at = 0;
        if !self.plain.is_empty() {
            let mut plain = self.incoming.buf[self.plain.clone()].to_vec();
            plain.extend(taken);
            taken = plain;
            self.plain = 0..0;
        }
        taken
    }

    /// Bytes received and not yet opened as records, for a protocol whose peer stopped
    /// speaking TLS after the record just read (Vision); after `take_pending`.
    pub fn take_raw(&mut self) -> Vec<u8> {
        let raw = self.incoming.buf[self.incoming.start..self.incoming.end].to_vec();
        self.incoming.start = self.incoming.end;
        raw
    }

    /// A copy size that lets one read or write of the socket carry several records: what costs
    /// most per record here is the syscall, not the cipher.
    pub fn copy_buffer_size(&self) -> Option<usize> {
        (self.kernel() != (true, true)).then_some(RECORDS_PER_WRITE * MAX_PLAINTEXT)
    }

    /// Whether the kernel can take sending over: it writes records of the full size only.
    pub fn can_kernel_tx(&self) -> bool {
        self.max_plaintext >= MAX_PLAINTEXT
    }

    /// Whether records sealed in the process still wait to be sent.
    pub fn has_unsent(&self) -> bool {
        !self.batch.is_empty() || self.written < self.outgoing.len()
    }

    /// Handles the messages the server sent after the handshake: tickets are kept to resume
    /// with, a KeyUpdate moves the read keys on and, if asked, answers with one of its own.
    fn post_handshake(&mut self) -> io::Result<()> {
        while self.messages.len() >= 4 {
            let length = (usize::from(self.messages[1]) << 16)
                | (usize::from(self.messages[2]) << 8)
                | usize::from(self.messages[3]);
            let kind = self.messages[0];
            match kind {
                NEW_SESSION_TICKET if length <= MAX_TICKET_BODY => {}
                KEY_UPDATE if length == 1 => {}
                NEW_SESSION_TICKET => return Err(protocol("session ticket is too large")),
                KEY_UPDATE => return Err(protocol("malformed key update")),
                _ => return Err(protocol("unexpected handshake message after the handshake")),
            }
            if self.messages.len() < 4 + length {
                break;
            }
            let requested = self.messages.get(4).copied();
            match kind {
                NEW_SESSION_TICKET => {
                    if let Some(resumption) = &self.resumption {
                        resumption
                            .ticket(&self.messages[4..4 + length])
                            .map_err(|_| protocol("malformed session ticket"))?;
                    }
                }
                KEY_UPDATE => {
                    if requested.is_none_or(|value| value > 1) {
                        return Err(protocol("malformed key update"));
                    }
                    // What follows it in its record was sealed under the old keys (RFC 8446 §5.1).
                    if self.messages.len() > 4 + length {
                        return Err(protocol("key update not at the end of its record"));
                    }
                    let next = self
                        .read
                        .next()
                        .ok_or_else(|| protocol("key update without the traffic secret"))?;
                    if let Some(kernel) = self.kernel.as_ref().filter(|kernel| kernel.rx) {
                        kernel_rekey()?;
                        (kernel.ops.install)(&self.io, false, &next).map_err(kernel_key_update)?;
                    }
                    self.read = next;
                    if requested == Some(1) && !self.write_closed {
                        match &mut self.kernel {
                            Some(kernel) if kernel.tx => {
                                kernel_rekey()?;
                                kernel.key_update_due = true;
                            }
                            _ => {
                                const RESPONSE: &[u8] = &[KEY_UPDATE, 0, 0, 1, 0];
                                const RESPONSE_BYTES: usize = HEADER + RESPONSE.len() + 1 + TAG;
                                if self.outgoing.len() + RESPONSE_BYTES > MAX_QUEUED_BYTES {
                                    return Err(protocol("too many queued key update responses"));
                                }
                                self.write.seal(HANDSHAKE, RESPONSE, &mut self.outgoing);
                                self.write = self.write.next().ok_or_else(|| {
                                    protocol("key update without the traffic secret")
                                })?;
                            }
                        }
                    }
                }
                _ => return Err(protocol("unexpected handshake message after the handshake")),
            }
            self.messages.drain(..4 + length);
        }
        if self.messages.is_empty() {
            self.messages = Vec::new();
        }
        Ok(())
    }

    /// Data may not split a handshake message (RFC 8446 §5.1).
    fn data_allowed(&self) -> io::Result<()> {
        match self.messages.is_empty() {
            true => Ok(()),
            false => Err(protocol("data inside a handshake message")),
        }
    }

    /// Takes in a record of `kind` with its plaintext: data is left for reading, the rest
    /// handled.
    fn record(&mut self, kind: u8, plaintext: &[u8]) -> io::Result<Option<Range<usize>>> {
        match kind {
            APPLICATION_DATA => {
                self.data_allowed()?;
                return Ok(Some(0..plaintext.len()));
            }
            HANDSHAKE => {
                self.messages.extend_from_slice(plaintext);
                self.post_handshake()?;
            }
            ALERT => match plaintext {
                [_, CLOSE_NOTIFY] => self.read_closed = true,
                [_, USER_CANCELED] => {}
                [_, alert] => {
                    let what = format!("{:?}", rustls::AlertDescription::from(*alert));
                    return Err(protocol(&format!(
                        "the peer closed with TLS alert `{}`",
                        crate::verify::words(&what)
                    )));
                }
                _ => return Err(protocol("malformed alert")),
            },
            _ => return Err(protocol("unexpected record type")),
        }
        Ok(None)
    }

    /// Opens the next whole record in `incoming`, if there is one; false if there is not.
    fn open_record(&mut self) -> io::Result<bool> {
        let Some((header, range)) = self
            .incoming
            .take_record()
            .map_err(|_| protocol("oversized record"))?
        else {
            return Ok(false);
        };
        let start = range.start;
        let (kind, length) =
            open_after_handshake(&mut self.read, header, self.incoming.payload(range))?;
        if kind == APPLICATION_DATA {
            self.data_allowed()?;
            self.plain = start..start + length;
            return Ok(true);
        }
        let plaintext = self.incoming.buf[start..start + length].to_vec();
        self.record(kind, &plaintext)?;
        Ok(true)
    }

    /// Reads whole records up to the end of what was received, decrypting them here: the kernel
    /// then picks up at a record boundary.
    #[cfg(feature = "unstable-ktls")]
    pub fn drain_records(&mut self) -> io::Result<()> {
        while self.open_record()? {
            let plain = std::mem::replace(&mut self.plain, 0..0);
            self.pending.extend_from_slice(&self.incoming.buf[plain]);
        }
        Ok(())
    }
}

/// A KeyUpdate while the kernel holds the keys: before 6.14 the kernel keeps the old ones, and
/// the connection would go on under keys the peer left behind.
fn kernel_rekey() -> io::Result<()> {
    // `OURS_KERNEL_TLS_NO_REKEY` stands in for an older kernel, so the refusal can be tested
    // where 6.14 is what runs.
    #[cfg(feature = "unstable-ktls")]
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    #[cfg(feature = "unstable-ktls")]
    let supported = *SUPPORTED.get_or_init(|| {
        std::env::var_os("OURS_KERNEL_TLS_NO_REKEY").is_none()
            && ours_ktls_sys::supports_key_update()
    });
    #[cfg(not(feature = "unstable-ktls"))]
    let supported = false;
    if supported {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tls: key update on kernel TLS needs Linux 6.14 or later",
        ))
    }
}

fn kernel_key_update(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("kernel TLS key update: {error}"))
}

fn protocol(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("tls: {message}"))
}

fn itself(tcp: &TcpStream) -> &TcpStream {
    tcp
}

impl TlsStream<TcpStream> {
    /// Sends batches of records from [`zerocopy::MIN_WRITE`] bytes on with MSG_ZEROCOPY, sparing
    /// the kernel a zeroed page for every page it would copy them into.
    ///
    /// Not with `unstable-ktls`: the kernel may take writes over at any point there, and its
    /// sends do not go round the readiness that zerocopy notices spoil.
    pub fn with_zerocopy(mut self) -> Self {
        if cfg!(not(feature = "unstable-ktls")) {
            self.zerocopy = Some(Box::new(Zerocopy {
                tcp: itself,
                cache: zerocopy::Cache::default(),
                writable: zerocopy::Writable::default(),
            }));
        }
        self
    }
}

impl<S: AsyncWrite + Unpin> TlsStream<S> {
    pub fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.send(cx);
        if result.is_pending() {
            self.write_waker = Some(cx.waker().clone());
        }
        result
    }

    /// The send took over the socket's write registration: the writer waiting on it is woken
    /// once the send is done, not while it waits too, since a writer polled in the same task
    /// would then wake that task over and over while the socket stays full.
    fn poll_send_from_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.send(cx);
        if result.is_ready()
            && let Some(waker) = self.write_waker.take()
        {
            waker.wake();
        }
        result
    }

    fn send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.batch.is_empty() {
            let written = match self.zerocopy.as_deref_mut() {
                Some(zerocopy) => ready!(zerocopy.poll_send(cx, &self.io, &mut self.batch))?,
                None => {
                    let mut iov = [io::IoSlice::new(&[]); RECORDS_PER_WRITE];
                    let records = self.batch.unsent();
                    let bytes = self.batch.bytes();
                    for (slice, record) in iov.iter_mut().zip(records) {
                        *slice = io::IoSlice::new(&bytes[record.clone()]);
                    }
                    let iov = &iov[..records.len()];
                    ready!(Pin::new(&mut self.io).poll_write_vectored(cx, iov))?
                }
            };
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.batch.advance(written);
        }
        self.batch.sent();
        while self.written < self.outgoing.len() {
            let unsent = &self.outgoing[self.written..];
            let written = match self.zerocopy.as_deref_mut() {
                Some(zerocopy) => ready!(zerocopy.poll_write(cx, &self.io, unsent))?,
                None => ready!(Pin::new(&mut self.io).poll_write(cx, unsent))?,
            };
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += written;
        }
        // Not left for the flush: a request written alone, as VLESS's is, may get none until data
        // follows, and the storage the cache gave for it may be a whole read buffer.
        recycle_buffer(std::mem::take(&mut self.outgoing));
        self.written = 0;
        Poll::Ready(Ok(()))
    }

    /// Writes `buf` to the connection as it is, past TLS: for Vision, which goes on over the
    /// same socket.
    pub fn poll_write_raw(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.zerocopy.as_deref_mut() {
            Some(zerocopy) => zerocopy.poll_write(cx, &self.io, buf),
            None => Pin::new(&mut self.io).poll_write(cx, buf),
        }
    }

    /// Sends the KeyUpdate the kernel owes the peer, then moves the kernel's keys on.
    fn poll_key_update(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(kernel) = self.kernel.as_mut().filter(|kernel| kernel.key_update_due) else {
            return Poll::Ready(Ok(()));
        };
        ready!((kernel.ops.send)(
            &self.io,
            cx,
            HANDSHAKE,
            &[KEY_UPDATE, 0, 0, 1, 0]
        ))?;
        kernel.key_update_due = false;
        self.write = self
            .write
            .next()
            .ok_or_else(|| protocol("key update without the traffic secret"))?;
        (kernel.ops.install)(&self.io, true, &self.write).map_err(kernel_key_update)?;
        Poll::Ready(Ok(()))
    }

    fn kernel_tx(&self) -> bool {
        self.kernel.as_ref().is_some_and(|kernel| kernel.tx)
    }

    /// Whether [`TlsStream::poll_write_from`] can take writes now.
    pub fn can_write_from(&self) -> bool {
        !self.kernel_tx() && !self.write_closed
    }

    /// Writes plaintext that `source` reads straight into the records it goes out in: one
    /// record's payload per slice it is handed, and the records are sealed where they lie. This
    /// spares copying the plaintext from a buffer of the caller's into the records, which costs
    /// about as much as encrypting it. The records' buffer is taken only once `source` is ready.
    ///
    /// Ready with how many bytes `source` gave (0 at its end), `None` when it had none yet;
    /// Pending while earlier records still wait to be sent.
    pub fn poll_write_from(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut dyn ours_net_sys::ReadInto,
    ) -> Poll<io::Result<Option<usize>>> {
        if !self.can_write_from() {
            return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
        }
        ready!(self.poll_send(cx))?;
        let max = self.max_plaintext;
        let starts: [usize; RECORDS_PER_WRITE];
        let read = loop {
            match source.poll_read_ready(cx) {
                Poll::Ready(ready) => ready?,
                Poll::Pending => return Poll::Ready(Ok(None)),
            }
            let records = if large_batches().is_crowded() {
                SMALL_BATCH
            } else {
                RECORDS_PER_WRITE
            };
            self.batch.reserve(records, max);
            let batch = &mut self.batch;
            let placed: [usize; RECORDS_PER_WRITE] =
                std::array::from_fn(|index| batch.place(index, max, 0, 0));
            let mut rest = batch.slots();
            let mut taken = 0;
            let mut slices: [io::IoSliceMut<'_>; RECORDS_PER_WRITE] =
                std::array::from_fn(|index| {
                    if index >= records {
                        return io::IoSliceMut::new(&mut []);
                    }
                    let (_, slot) =
                        std::mem::take(&mut rest).split_at_mut(placed[index] + HEADER - taken);
                    let (payload, after) = slot.split_at_mut(max);
                    taken = placed[index] + HEADER + max;
                    rest = after;
                    io::IoSliceMut::new(payload)
                });
            match source.read_into(&mut slices) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                read => {
                    starts = placed;
                    break read?;
                }
            }
        };
        let mut left = read;
        for start in starts {
            if left == 0 {
                break;
            }
            let len = left.min(max);
            let length =
                self.write
                    .seal_in_place(APPLICATION_DATA, &mut self.batch.slots()[start..], len);
            self.batch.sealed(start, length);
            left -= len;
        }
        if let Poll::Ready(Err(error)) = self.poll_send(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(Some(read)))
    }

    /// How [`TlsStream::poll_write_records`] wants its buffers laid out, while it takes them.
    pub fn record_room(&self) -> Option<ours_bufpool::RecordRoom> {
        self.can_write_from().then_some(ours_bufpool::RecordRoom {
            head: HEADER,
            max: self.max_plaintext,
            tail: 1 + TAG,
            count: RECORDS_PER_WRITE,
        })
    }

    /// Takes `buf` with the plaintext of `records` in it, laid out as [`TlsStream::record_room`]
    /// says, and seals and sends the records where they lie: the writer framed its data in
    /// place and nothing is copied. Until earlier records are sent, `buf` stays with the caller.
    pub fn poll_write_records(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<ours_bufpool::Buf>,
        records: &[Range<usize>],
    ) -> Poll<io::Result<()>> {
        if !self.can_write_from() || records.len() > RECORDS_PER_WRITE {
            return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
        }
        ready!(self.poll_send(cx))?;
        let mut lent = buf.take().expect("a buffer to write");
        for record in records {
            assert!(
                record.start >= HEADER
                    && record.len() <= self.max_plaintext
                    && record.end + 1 + TAG <= lent.len(),
                "record outside its room"
            );
            let start = record.start - HEADER;
            let length =
                self.write
                    .seal_in_place(APPLICATION_DATA, &mut lent[start..], record.len());
            self.batch.sealed(start, length);
        }
        self.batch.lent = Some(lent);
        if let Poll::Ready(Err(error)) = self.poll_send(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }

    /// Seals `amount` bytes of `bufs` into records of their own slots, each placed so that the
    /// longest piece copied into it keeps the alignment it has in its slice.
    fn seal_batch(&mut self, bufs: &[io::IoSlice<'_>], amount: usize) {
        let max = self.max_plaintext;
        let records = amount.div_ceil(max);
        self.batch.reserve(records, max);
        let mut pieces = Pieces::new(bufs);
        for index in 0..records {
            let len = (amount - index * max).min(max);
            let (at, address) = pieces.longest(len);
            let start = self.batch.place(index, max, at, address);
            let slot = &mut self.batch.slots()[start + HEADER..start + HEADER + len];
            let mut at = 0;
            pieces.take(len, |piece| {
                slot[at..at + piece.len()].copy_from_slice(piece);
                at += piece.len();
            });
            let length =
                self.write
                    .seal_in_place(APPLICATION_DATA, &mut self.batch.slots()[start..], len);
            self.batch.sealed(start, length);
        }
    }

    /// Seals `amount` bytes of `bufs` into `outgoing`, record after record.
    fn seal_outgoing(&mut self, bufs: &[io::IoSlice<'_>], amount: usize) {
        let records = amount.div_ceil(self.max_plaintext);
        let capacity = amount + records * (HEADER + 1 + TAG);
        if self.outgoing.capacity() == 0 {
            self.outgoing = take_storage(capacity);
        } else if self.outgoing.capacity() < capacity {
            self.outgoing.reserve_exact(capacity);
        }
        let mut pieces = Pieces::new(bufs);
        let mut taken = 0;
        while taken < amount {
            let len = (amount - taken).min(self.max_plaintext);
            self.write
                .seal_with(APPLICATION_DATA, len, 0, &mut self.outgoing, |out| {
                    pieces.take(len, |piece| out.extend_from_slice(piece))
                });
            taken += len;
        }
    }
}

/// The bytes of a vectored write, taken from the front.
struct Pieces<'a> {
    slices: std::slice::Iter<'a, io::IoSlice<'a>>,
    current: &'a [u8],
}

impl<'a> Pieces<'a> {
    fn new(bufs: &'a [io::IoSlice<'a>]) -> Self {
        Pieces {
            slices: bufs.iter(),
            current: &[],
        }
    }

    /// Of the next `len` bytes, where the longest piece from one slice starts among them, and
    /// its address.
    fn longest(&self, len: usize) -> (usize, usize) {
        let mut best = (0, 0, self.current.as_ptr() as usize);
        let mut at = 0;
        for piece in std::iter::once(self.current).chain(self.slices.clone().map(|buf| &buf[..])) {
            if at >= len {
                break;
            }
            let n = piece.len().min(len - at);
            if n > best.0 {
                best = (n, at, piece.as_ptr() as usize);
            }
            at += n;
        }
        (best.1, best.2)
    }

    /// Hands the next `len` bytes to `sink`, a piece at a time.
    fn take(&mut self, mut len: usize, mut sink: impl FnMut(&[u8])) {
        while len > 0 {
            while self.current.is_empty() {
                self.current = self.slices.next().expect("slices hold the amount");
            }
            let n = len.min(self.current.len());
            sink(&self.current[..n]);
            self.current = &self.current[n..];
            len -= n;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// For splice, which stopped at a record that is not data: reads that record.
    #[cfg(feature = "unstable-ktls")]
    pub fn poll_kernel_record(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<ours_net_sys::splice::Record>> {
        use ours_net_sys::splice::Record;
        let kernel = self.kernel.as_mut().expect("kernel reads");
        let mut scratch = Scratch::new();
        let (kind, length) = ready!((kernel.ops.recv)(&self.io, cx, &mut scratch.0))?;
        if kind == APPLICATION_DATA {
            self.data_allowed()?;
            return Poll::Ready(Ok(if length == 0 {
                Record::End
            } else {
                Record::Data(scratch.0[..length].to_vec())
            }));
        }
        let plaintext = scratch.0[..length].to_vec();
        self.record(kind, &plaintext)?;
        if let Poll::Ready(Err(error)) = self.poll_key_update(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(if self.read_closed {
            Record::End
        } else {
            Record::Handled
        }))
    }

    /// Reading when the kernel decrypts.
    fn poll_read_kernel(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.pending_at < self.pending.len() {
                let n = (self.pending.len() - self.pending_at).min(buf.remaining());
                buf.put_slice(&self.pending[self.pending_at..self.pending_at + n]);
                self.pending_at += n;
                if self.pending_at == self.pending.len() {
                    self.pending = Vec::new();
                    self.pending_at = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.read_closed {
                return Poll::Ready(Ok(()));
            }
            if let Poll::Ready(Err(error)) = self.poll_key_update(cx) {
                return Poll::Ready(Err(error));
            }
            let kernel = self.kernel.as_mut().expect("kernel reads");
            let direct = buf.remaining() > MAX_PLAINTEXT;
            let mut scratch = Scratch::new();
            let target: &mut [u8] = if direct {
                buf.initialize_unfilled()
            } else {
                &mut scratch.0
            };
            let (kind, length) = ready!((kernel.ops.recv)(&self.io, cx, target))?;
            if kind == APPLICATION_DATA {
                self.data_allowed()?;
                if length == 0 {
                    self.read_closed = true;
                    continue;
                }
                if direct {
                    buf.advance(length);
                } else {
                    let n = length.min(buf.remaining());
                    buf.put_slice(&scratch.0[..n]);
                    self.pending = scratch.0[n..length].to_vec();
                }
                return Poll::Ready(Ok(()));
            }
            let plaintext = if direct {
                buf.initialize_unfilled()[..length].to_vec()
            } else {
                scratch.0[..length].to_vec()
            };
            self.record(kind, &plaintext)?;
            // The answer to a KeyUpdate goes now: a connection that only receives writes nothing
            // else that would carry it.
            if self.has_unsent()
                && let Poll::Ready(Err(error)) = self.poll_send_from_read(cx)
            {
                return Poll::Ready(Err(error));
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.kernel.as_ref().is_some_and(|kernel| kernel.rx) {
            return this.poll_read_kernel(cx, buf);
        }
        loop {
            if this.pending_at < this.pending.len() {
                let n = (this.pending.len() - this.pending_at).min(buf.remaining());
                buf.put_slice(&this.pending[this.pending_at..this.pending_at + n]);
                this.pending_at += n;
                if this.pending_at == this.pending.len() {
                    this.pending = Vec::new();
                    this.pending_at = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if !this.plain.is_empty() {
                let n = this.plain.len().min(buf.remaining());
                buf.put_slice(&this.incoming.buf[this.plain.start..this.plain.start + n]);
                this.plain.start += n;
                return Poll::Ready(Ok(()));
            }
            if this.read_closed {
                return Poll::Ready(Ok(()));
            }
            if this.open_record()? {
                continue;
            }
            if this.has_unsent()
                && let Poll::Ready(Err(error)) = this.poll_send_from_read(cx)
            {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = this.poll_key_update(cx) {
                return Poll::Ready(Err(error));
            }
            let mut spare = ReadBuf::new(this.incoming.spare_for_data());
            match Pin::new(&mut this.io).poll_read(cx, &mut spare) {
                Poll::Ready(result) => result?,
                Poll::Pending => {
                    this.incoming.release_if_empty();
                    return Poll::Pending;
                }
            }
            let read = spare.filled().len();
            if read == 0 {
                if this.incoming.is_empty() {
                    this.read_closed = true;
                    continue;
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.incoming.filled(read);
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// Reads into `buf` and opens each record where it lies there: the plaintext stays in `buf`,
    /// in the ranges pushed to `data`. Returns how much of `buf` was used, 0 at the end of the
    /// stream. `poll_read` copies all plaintext out of the stream's own buffer; here only a
    /// record cut off by the end of `buf` is copied, to be finished in the next one.
    pub fn poll_read_ranges(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<Range<usize>>,
    ) -> Poll<io::Result<usize>> {
        let direct = !self.kernel.as_ref().is_some_and(|kernel| kernel.rx)
            && self.pending_at == self.pending.len()
            && self.plain.is_empty()
            && buf.len() >= 2 * (HEADER + MAX_CIPHERTEXT)
            // A plain read may have left more than `buf` holds: its own buffer is larger.
            && self.incoming.end - self.incoming.start <= buf.len();
        if !direct {
            let mut read = ReadBuf::new(buf);
            ready!(Pin::new(&mut *self).poll_read(cx, &mut read))?;
            let n = read.filled().len();
            if n > 0 {
                data.push(0..n);
            }
            return Poll::Ready(Ok(n));
        }
        if self.read_closed {
            return Poll::Ready(Ok(0));
        }
        if self.has_unsent()
            && let Poll::Ready(Err(error)) = self.poll_send_from_read(cx)
        {
            return Poll::Ready(Err(error));
        }
        if let Poll::Ready(Err(error)) = self.poll_key_update(cx) {
            return Poll::Ready(Err(error));
        }
        let first = data.len();
        let mut filled = self.incoming.move_into(buf);
        let mut at = 0;
        let mut eof = false;
        let mut pending = false;
        loop {
            while !self.read_closed
                && let Some((header, length)) = whole_record(&buf[at..filled])?
            {
                let payload = at + HEADER..at + HEADER + length;
                let (kind, plain) =
                    open_after_handshake(&mut self.read, header, &mut buf[payload.clone()])?;
                if kind == APPLICATION_DATA {
                    self.data_allowed()?;
                    if plain > 0 {
                        data.push(payload.start..payload.start + plain);
                    }
                } else {
                    let plaintext = buf[payload.start..payload.start + plain].to_vec();
                    self.record(kind, &plaintext)?;
                }
                at = payload.end;
            }
            if self.read_closed || eof || pending {
                break;
            }
            // A read needs room for a whole record. Without data to return yet, what was opened
            // (handshake records only) is dropped to make that room rather than stopping here.
            if buf.len() - filled < HEADER + MAX_CIPHERTEXT {
                if data.len() > first {
                    break;
                }
                buf.copy_within(at..filled, 0);
                filled -= at;
                at = 0;
            }
            let mut spare = ReadBuf::new(&mut buf[filled..]);
            match Pin::new(&mut self.io).poll_read(cx, &mut spare) {
                Poll::Ready(Ok(())) if spare.filled().is_empty() => eof = true,
                Poll::Ready(Ok(())) => filled += spare.filled().len(),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => pending = true,
            }
        }
        if self.read_closed {
            return Poll::Ready(Ok(at));
        }
        if filled > at {
            if eof {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.incoming.keep(&buf[at..filled]);
        } else if eof {
            self.read_closed = true;
        }
        if data.len() == first && !eof {
            return Poll::Pending;
        }
        Poll::Ready(Ok(at))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[io::IoSlice::new(buf)])
    }

    // A record spans the slices, so an h2 frame header and its payload leave in one record.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.kernel_tx() {
            ready!(this.poll_key_update(cx))?;
            return Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        }
        ready!(this.poll_send(cx))?;
        let total = bufs.iter().map(|buf| buf.len()).sum::<usize>();
        let amount = total.min(this.max_plaintext * RECORDS_PER_WRITE);
        if amount == 0 {
            return Poll::Ready(Ok(0));
        }
        if amount >= this.max_plaintext && this.io.is_write_vectored() {
            this.seal_batch(bufs, amount);
        } else {
            this.seal_outgoing(bufs, amount);
        }
        if let Poll::Ready(Err(error)) = this.poll_send(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(amount))
    }

    fn is_write_vectored(&self) -> bool {
        !self.kernel_tx() || self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_send(cx))?;
        this.batch.release();
        ready!(this.poll_key_update(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_closed {
            match &this.kernel {
                Some(kernel) if kernel.tx => {
                    ready!((kernel.ops.send)(&this.io, cx, ALERT, &[1, CLOSE_NOTIFY]))?;
                }
                _ => this
                    .write
                    .seal(ALERT, &[1, CLOSE_NOTIFY], &mut this.outgoing),
            }
            this.write_closed = true;
        }
        ready!(this.poll_send(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::super::record::{Keys, MAX_PLAINTEXT};
    use super::super::schedule::SUITES;
    use super::*;

    fn done(peer_limit: bool, max_plaintext: usize) -> Done {
        let suite = SUITES[0];
        Done {
            read: Keys::new(suite, vec![1; suite.hash.len()]),
            write: Keys::new(suite, vec![2; suite.hash.len()]),
            alpn: None,
            max_plaintext,
            peer_limit,
            verified: true,
            resumption: None,
        }
    }

    /// Records that cut through a key change or a handshake message end the connection.
    #[tokio::test]
    async fn handshake_messages_keep_to_their_records() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let suite = SUITES[0];
        let cases: [&[(u8, &[u8])]; 2] = [
            &[(HANDSHAKE, &[KEY_UPDATE, 0, 0, 1, 0, NEW_SESSION_TICKET, 0])],
            &[
                (HANDSHAKE, &[NEW_SESSION_TICKET, 0, 0, 8, 1]),
                (APPLICATION_DATA, b"data"),
            ],
        ];
        for (index, records) in cases.into_iter().enumerate() {
            let (io, mut peer) = tokio::io::duplex(8 * 1024);
            let mut stream = TlsStream::new(io, Incoming::default(), done(false, MAX_PLAINTEXT));
            let mut keys = Keys::new(suite, vec![1; suite.hash.len()]);
            let mut wire = Vec::new();
            for (kind, plaintext) in records {
                keys.seal(*kind, plaintext, &mut wire);
            }
            peer.write_all(&wire).await.unwrap();
            let mut buf = [0u8; 64];
            let read = stream.read(&mut buf).await;
            assert!(read.is_err(), "case {index}: got {read:?}");
        }
    }

    #[tokio::test]
    async fn a_flushed_software_stream_releases_record_storage() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for suite in SUITES {
            let (io, mut peer) = tokio::io::duplex(256 * 1024);
            let mut established = done(false, MAX_PLAINTEXT);
            established.read = Keys::new(suite, vec![1; suite.hash.len()]);
            established.write = Keys::new(suite, vec![2; suite.hash.len()]);
            let mut stream = TlsStream::new(io, Incoming::default(), established);
            let mut keys = Keys::new(suite, vec![2; suite.hash.len()]);
            for payload in [vec![7; 4 * MAX_PLAINTEXT], b"after idle".to_vec()] {
                stream.write_all(&payload).await.unwrap();
                stream.flush().await.unwrap();
                assert_eq!(
                    stream.outgoing.capacity(),
                    0,
                    "flushed ciphertext must not stay on each idle TLS connection"
                );
                let mut plain = Vec::new();
                while plain.len() < payload.len() {
                    let mut header = [0; HEADER];
                    peer.read_exact(&mut header).await.unwrap();
                    let mut sealed =
                        vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                    peer.read_exact(&mut sealed).await.unwrap();
                    let (kind, count) = keys.open(&header, &mut sealed).unwrap();
                    assert_eq!(kind, APPLICATION_DATA);
                    plain.extend_from_slice(&sealed[..count]);
                }
                assert_eq!(
                    plain, payload,
                    "recycling must preserve records and sequence numbers across idle"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_waiting_reader_does_not_strand_a_flushing_writer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (io, peer) = tokio::io::duplex(4096);
        let stream = TlsStream::new(io, Incoming::default(), done(false, MAX_PLAINTEXT));
        let (mut reader, mut writer) = tokio::io::split(stream);
        let reading = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while reader.read(&mut buf).await.unwrap_or(0) > 0 {}
        });
        // The peer keeps the reader busy with small records while it drains the writer slowly.
        let (mut peer_read, mut peer_write) = tokio::io::split(peer);
        let feeding = tokio::spawn(async move {
            let suite = SUITES[0];
            let mut keys = Keys::new(suite, vec![1; suite.hash.len()]);
            loop {
                let mut record = Vec::new();
                keys.seal(APPLICATION_DATA, b"tick", &mut record);
                if peer_write.write_all(&record).await.is_err() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_micros(200)).await;
            }
        });
        let draining = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                if peer_read.read(&mut buf).await.unwrap_or(0) == 0 {
                    break;
                }
            }
        });
        let payload = vec![7u8; 256 * 1024];
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            writer.write_all(&payload).await.unwrap();
            writer.flush().await.unwrap();
        })
        .await
        .expect("the writer was never woken once the socket drained");
        reading.abort();
        feeding.abort();
        draining.abort();
    }

    #[tokio::test]
    async fn a_reader_in_the_writer_s_task_does_not_wake_it_while_the_socket_is_full() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::Wake;
        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let (io, _peer) = tokio::io::duplex(4096);
        let mut stream = TlsStream::new(io, Incoming::default(), done(false, MAX_PLAINTEXT));
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let mut cx = Context::from_waker(&waker);
        let payload = vec![7u8; 64 * 1024];
        while Pin::new(&mut stream)
            .poll_write(&mut cx, &payload)
            .is_ready()
        {}
        assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
        for _ in 0..3 {
            let mut buf = [0u8; 1024];
            assert!(
                Pin::new(&mut stream)
                    .poll_read(&mut cx, &mut ReadBuf::new(&mut buf))
                    .is_pending()
            );
            assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
        }
        assert_eq!(
            count.0.load(Ordering::Relaxed),
            0,
            "a full socket must leave the task asleep"
        );
    }

    #[tokio::test]
    async fn records_open_in_the_reader_s_buffer_across_cuts_and_plain_reads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let suite = SUITES[0];
        let (io, mut peer) = tokio::io::duplex(8 * 1024);
        let mut stream = TlsStream::new(io, Incoming::default(), done(false, MAX_PLAINTEXT));
        let sizes = [
            MAX_PLAINTEXT,
            1,
            700,
            MAX_PLAINTEXT,
            0,
            5000,
            MAX_PLAINTEXT - 1,
            33,
            MAX_PLAINTEXT,
            9000,
        ];
        let mut expected = Vec::new();
        let mut wire = Vec::new();
        let mut keys = Keys::new(suite, vec![1; suite.hash.len()]);
        for (n, size) in sizes.iter().cycle().take(40).enumerate() {
            let plain: Vec<u8> = (0..*size).map(|i| (i * 13 + n) as u8).collect();
            keys.seal(APPLICATION_DATA, &plain, &mut wire);
            expected.extend_from_slice(&plain);
        }
        keys.seal(ALERT, &[1, CLOSE_NOTIFY], &mut wire);
        let writer = tokio::spawn(async move {
            // Pieces that cut records anywhere, headers included.
            for piece in wire.chunks(7001) {
                peer.write_all(piece).await.unwrap();
            }
            peer
        });
        let mut got = Vec::new();
        let mut buf = vec![0u8; 2 * (HEADER + MAX_CIPHERTEXT) + 100];
        let mut ranges = Vec::new();
        for turn in 0.. {
            if turn % 5 == 4 {
                // A plain read leaves part of a record to be read the plain way first.
                let mut small = [0u8; 1000];
                let n = stream.read(&mut small).await.unwrap();
                got.extend_from_slice(&small[..n]);
                if n == 0 {
                    break;
                }
                continue;
            }
            ranges.clear();
            let used =
                std::future::poll_fn(|cx| stream.poll_read_ranges(cx, &mut buf, &mut ranges))
                    .await
                    .unwrap();
            for range in &ranges {
                assert!(
                    range.end <= used,
                    "data lies in the part of the buffer reported used"
                );
                got.extend_from_slice(&buf[range.clone()]);
            }
            if used == 0 {
                break;
            }
        }
        assert_eq!(got.len(), expected.len());
        assert!(got == expected, "plaintext differs");
        drop(writer.await.unwrap());
    }

    /// Both read paths refuse the same records with the same words.
    #[tokio::test]
    async fn malformed_records_are_refused_alike_by_both_reads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let suite = SUITES[0];
        let mut keys = Keys::new(suite, vec![1; suite.hash.len()]);
        let mut tampered = Vec::new();
        keys.seal(APPLICATION_DATA, b"data", &mut tampered);
        *tampered.last_mut().unwrap() ^= 1;
        let mut oversized = vec![APPLICATION_DATA, 3, 3];
        oversized.extend_from_slice(&(MAX_CIPHERTEXT as u16 + 1).to_be_bytes());
        let cases = [
            ("oversized record", oversized),
            (
                "unexpected record after the handshake",
                vec![HANDSHAKE, 3, 3, 0, 1, 0],
            ),
            ("bad record MAC", tampered),
        ];
        for (want, wire) in cases {
            for ranges in [false, true] {
                let (io, mut peer) = tokio::io::duplex(1 << 20);
                peer.write_all(&wire).await.unwrap();
                let mut stream =
                    TlsStream::new(io, Incoming::default(), done(false, MAX_PLAINTEXT));
                let mut buf = vec![0u8; 2 * (HEADER + MAX_CIPHERTEXT)];
                let error = if ranges {
                    std::future::poll_fn(|cx| {
                        stream.poll_read_ranges(cx, &mut buf, &mut Vec::new())
                    })
                    .await
                    .unwrap_err()
                } else {
                    stream.read(&mut buf).await.unwrap_err()
                };
                assert_eq!(
                    error.to_string(),
                    format!("tls: {want}"),
                    "ranges: {ranges}"
                );
            }
        }
    }

    #[tokio::test]
    async fn ranges_after_a_plain_read_that_left_more_than_the_buffer_holds() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let suite = SUITES[0];
        let mut keys = Keys::new(suite, vec![1; suite.hash.len()]);
        let mut wire = Vec::new();
        keys.seal(APPLICATION_DATA, b"x", &mut wire);
        let full = vec![9u8; MAX_PLAINTEXT];
        for _ in 0..4 {
            keys.seal(APPLICATION_DATA, &full, &mut wire);
        }
        let (io, mut peer) = tokio::io::duplex(1 << 20);
        peer.write_all(&wire).await.unwrap();
        let mut stream = TlsStream::new(io, Incoming::default(), done(false, MAX_PLAINTEXT));
        let mut first = [0u8; 16];
        assert_eq!(stream.read(&mut first).await.unwrap(), 1);
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0;
        while got < 4 * MAX_PLAINTEXT {
            let mut ranges = Vec::new();
            let used =
                std::future::poll_fn(|cx| stream.poll_read_ranges(cx, &mut buf, &mut ranges))
                    .await
                    .unwrap();
            assert!(used > 0, "ended after {got} bytes");
            for range in ranges {
                assert!(buf[range.clone()].iter().all(|&b| b == 9));
                got += range.len();
            }
        }
        assert_eq!(got, 4 * MAX_PLAINTEXT);
    }

    #[tokio::test]
    async fn a_vectored_write_fills_records_across_its_slices() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let suite = SUITES[0];
        let (io, mut peer) = tokio::io::duplex(256 * 1024);
        let mut stream = TlsStream::new(io, Incoming::default(), done(false, MAX_PLAINTEXT));
        assert!(stream.is_write_vectored());
        let mut keys = Keys::new(suite, vec![2; suite.hash.len()]);
        let head = [9u8; 9];
        let body: Vec<u8> = (0..MAX_PLAINTEXT + 100).map(|i| i as u8).collect();
        let slices = [
            io::IoSlice::new(&head),
            io::IoSlice::new(&[]),
            io::IoSlice::new(&body),
        ];
        let written = stream.write_vectored(&slices).await.unwrap();
        assert_eq!(written, head.len() + body.len());
        stream.flush().await.unwrap();
        let mut expected = head.to_vec();
        expected.extend_from_slice(&body);
        let mut sizes = Vec::new();
        let mut plain = Vec::new();
        while plain.len() < expected.len() {
            let mut header = [0; HEADER];
            peer.read_exact(&mut header).await.unwrap();
            let mut sealed = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            peer.read_exact(&mut sealed).await.unwrap();
            let (kind, count) = keys.open(&header, &mut sealed).unwrap();
            assert_eq!(kind, APPLICATION_DATA);
            sizes.push(count);
            plain.extend_from_slice(&sealed[..count]);
        }
        assert_eq!(
            sizes,
            [MAX_PLAINTEXT, 109],
            "slices share records rather than starting their own"
        );
        assert_eq!(plain, expected);
    }

    /// A vectored socket that takes a few KiB per write, cutting records and slices.
    struct Trickle(tokio::io::DuplexStream);

    impl AsyncRead for Trickle {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Trickle {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let n = buf.len().min(7000);
            Pin::new(&mut self.0).poll_write(cx, &buf[..n])
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let mut gathered = Vec::new();
            for buf in bufs {
                gathered.extend_from_slice(&buf[..buf.len().min(7000 - gathered.len())]);
            }
            Pin::new(&mut self.0).poll_write(cx, &gathered)
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn large_writes_go_out_whole_from_their_slots_across_partial_sends() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let suite = SUITES[0];
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let mut stream =
            TlsStream::new(Trickle(io), Incoming::default(), done(false, MAX_PLAINTEXT));
        let mut keys = Keys::new(suite, vec![2; suite.hash.len()]);
        let head = [3u8; 9];
        let body: Vec<u8> = (0..3 * MAX_PLAINTEXT + 77)
            .map(|i| (i * 13) as u8)
            .collect();
        let mut expected = head.to_vec();
        expected.extend_from_slice(&body[1..]);
        expected.extend_from_slice(&body);
        let reader = tokio::spawn(async move {
            let mut sizes = Vec::new();
            let mut plain = Vec::new();
            while plain.len() < expected.len() {
                let mut header = [0; HEADER];
                peer.read_exact(&mut header).await.unwrap();
                let mut sealed = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                peer.read_exact(&mut sealed).await.unwrap();
                let (kind, count) = keys.open(&header, &mut sealed).unwrap();
                assert_eq!(kind, APPLICATION_DATA);
                sizes.push(count);
                plain.extend_from_slice(&sealed[..count]);
            }
            assert!(
                plain == expected,
                "plaintext differs from {} bytes sent",
                expected.len()
            );
            sizes
        });
        let slices = [io::IoSlice::new(&head), io::IoSlice::new(&body[1..])];
        assert_eq!(
            stream.write_vectored(&slices).await.unwrap(),
            head.len() + body.len() - 1
        );
        stream.write_all(&body).await.unwrap();
        stream.flush().await.unwrap();
        assert!(stream.batch.buf.is_none());
        let sizes = reader.await.unwrap();
        assert_eq!(
            sizes,
            [
                MAX_PLAINTEXT,
                MAX_PLAINTEXT,
                MAX_PLAINTEXT,
                85,
                MAX_PLAINTEXT,
                MAX_PLAINTEXT,
                MAX_PLAINTEXT,
                77
            ]
        );
    }

    /// Over a plain socket, batches of records go by zerocopy and the buffers they leave with
    /// the kernel are not refilled before it is done: the peer, which reads only once all is
    /// written, opens every record as sealed. Loopback copies, so zerocopy is forced on.
    #[cfg(not(feature = "unstable-ktls"))]
    #[tokio::test]
    async fn batches_left_with_the_kernel_arrive_as_sealed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if !zerocopy::force() {
            return;
        }
        let suite = SUITES[0];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (accepted, connected) = tokio::join!(
            listener.accept(),
            TcpStream::connect(listener.local_addr().unwrap())
        );
        let (mut peer, tcp) = (accepted.unwrap().0, connected.unwrap());
        let cookie = zerocopy::cookie(&tcp).unwrap();
        if !zerocopy::Cache::default().prepare(&tcp) {
            return;
        }
        let mut stream =
            TlsStream::new(tcp, Incoming::default(), done(false, MAX_PLAINTEXT)).with_zerocopy();
        let data: Vec<u8> = (0..4 * 1024 * 1024)
            .map(|i: usize| (i * 31 / 7) as u8)
            .collect();
        let mut keys = Keys::new(suite, vec![2; suite.hash.len()]);
        let moved = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            tokio::join!(
                async {
                    for chunk in data.chunks(100_000) {
                        stream.write_all(chunk).await.unwrap();
                    }
                    stream.flush().await.unwrap();
                    let sent = zerocopy::stats(cookie).map_or(0, |stats| stats.sent);
                    stream.shutdown().await.unwrap();
                    sent
                },
                async {
                    // Lets the socket fill, so sends wait with the kernel while more are sealed.
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    let mut plain = Vec::new();
                    let mut header = [0; HEADER];
                    while peer.read_exact(&mut header).await.is_ok() {
                        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
                        let mut record = vec![0; length];
                        peer.read_exact(&mut record).await.unwrap();
                        match keys.open(&header, &mut record) {
                            Ok((APPLICATION_DATA, count)) => {
                                plain.extend_from_slice(&record[..count])
                            }
                            _ => break,
                        }
                    }
                    plain
                }
            )
        })
        .await;
        let (sent, plain) = moved.expect("the records arrive");
        assert!(sent > 0, "no batch went by zerocopy");
        if let Some(at) = plain.iter().zip(&data).position(|(a, b)| a != b) {
            panic!("{} bytes sent, first changed at {at}", data.len());
        }
        assert_eq!(plain.len(), data.len(), "plaintext opened whole");
    }

    /// A source of `data`; with `spurious`, its first read finds nothing despite readiness.
    struct Source {
        data: Vec<u8>,
        at: usize,
        ready: bool,
        spurious: bool,
    }

    impl ours_net_sys::ReadInto for Source {
        fn poll_read_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.ready {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }

        fn read_into(&mut self, bufs: &mut [io::IoSliceMut<'_>]) -> io::Result<usize> {
            if std::mem::take(&mut self.spurious) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let start = self.at;
            for buf in bufs.iter_mut() {
                let n = buf.len().min(self.data.len() - self.at);
                buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
                self.at += n;
            }
            Ok(self.at - start)
        }
    }

    #[tokio::test]
    async fn a_read_into_records_is_short_while_many_batches_are_held() {
        let (io, _peer) = tokio::io::duplex(1024 * 1024);
        let mut stream = TlsStream::new(io, Incoming::default(), done(false, MAX_PLAINTEXT));
        let mut source = Source {
            data: vec![7; RECORDS_PER_WRITE * MAX_PLAINTEXT],
            at: 0,
            ready: true,
            spurious: false,
        };
        let mut held = Vec::new();
        while !large_batches().is_crowded() {
            held.push(large_batches().get());
        }
        let taken = std::future::poll_fn(|cx| stream.poll_write_from(cx, &mut source))
            .await
            .unwrap();
        assert_eq!(taken, Some(SMALL_BATCH * MAX_PLAINTEXT));
        assert_eq!(
            stream.batch.buf.as_ref().map(Buf::capacity),
            Some(small_batches().capacity())
        );
    }

    #[tokio::test]
    async fn plaintext_read_into_records_is_sealed_there_and_sent_in_order() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let suite = SUITES[0];
        let (io, mut peer) = tokio::io::duplex(1024 * 1024);
        let mut stream = TlsStream::new(io, Incoming::default(), done(false, MAX_PLAINTEXT));
        let mut keys = Keys::new(suite, vec![2; suite.hash.len()]);
        let data: Vec<u8> = (0..2 * MAX_PLAINTEXT + 300)
            .map(|i| (i * 7) as u8)
            .collect();
        let mut idle = Source {
            data: Vec::new(),
            at: 0,
            ready: false,
            spurious: false,
        };
        assert_eq!(
            std::future::poll_fn(|cx| stream.poll_write_from(cx, &mut idle))
                .await
                .unwrap(),
            None
        );
        assert!(
            stream.batch.buf.is_none(),
            "a source with nothing to read must not take a buffer"
        );
        let mut source = Source {
            data: data.clone(),
            at: 0,
            ready: true,
            spurious: true,
        };
        let taken = std::future::poll_fn(|cx| stream.poll_write_from(cx, &mut source))
            .await
            .unwrap();
        assert_eq!(taken, Some(data.len()));
        let ended = std::future::poll_fn(|cx| stream.poll_write_from(cx, &mut source))
            .await
            .unwrap();
        assert_eq!(ended, Some(0));
        stream.write_all(b"after").await.unwrap();
        stream.flush().await.unwrap();
        assert!(
            stream.batch.buf.is_none(),
            "flushed records must not stay on each idle TLS connection"
        );
        let mut expected = data;
        expected.extend_from_slice(b"after");
        let mut sizes = Vec::new();
        let mut plain = Vec::new();
        while plain.len() < expected.len() {
            let mut header = [0; HEADER];
            peer.read_exact(&mut header).await.unwrap();
            let mut sealed = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            peer.read_exact(&mut sealed).await.unwrap();
            let (kind, count) = keys.open(&header, &mut sealed).unwrap();
            assert_eq!(kind, APPLICATION_DATA);
            sizes.push(count);
            plain.extend_from_slice(&sealed[..count]);
        }
        assert_eq!(sizes, [MAX_PLAINTEXT, MAX_PLAINTEXT, 300, 5]);
        assert!(
            plain == expected,
            "plaintext differs from {} bytes sent",
            expected.len()
        );
    }

    #[tokio::test]
    async fn records_laid_out_by_the_writer_are_sealed_where_they_lie() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let suite = SUITES[0];
        let (io, mut peer) = tokio::io::duplex(16);
        let mut stream =
            TlsStream::new(Trickle(io), Incoming::default(), done(false, MAX_PLAINTEXT));
        let room = stream.record_room().unwrap();
        assert_eq!(
            (room.head, room.max, room.tail, room.count),
            (HEADER, MAX_PLAINTEXT, 1 + TAG, RECORDS_PER_WRITE)
        );
        let mut cx = Context::from_waker(Waker::noop());
        let mut too_many = Some(ours_bufpool::Buf::new(1, 0));
        let ranges = vec![HEADER..HEADER; RECORDS_PER_WRITE + 1];
        assert!(
            matches!(stream.poll_write_records(&mut cx, &mut too_many, &ranges), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Unsupported)
        );
        assert!(too_many.is_some());
        let stride = room.head + room.max + room.tail + 3;
        let lens = [MAX_PLAINTEXT, 1, 5000];
        let mut buf = ours_bufpool::Buf::new(lens.len() * stride, 0);
        buf.commit(buf.capacity());
        let mut records = Vec::new();
        let mut expected = b"before".to_vec();
        for (index, len) in lens.into_iter().enumerate() {
            let start = index * stride + room.head + 3;
            for (at, byte) in buf[start..start + len].iter_mut().enumerate() {
                *byte = (at * 11 + index) as u8;
            }
            expected.extend_from_slice(&buf[start..start + len]);
            records.push(start..start + len);
        }
        expected.extend_from_slice(b"after");
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"before"),
            Poll::Ready(Ok(6))
        ));
        let mut lent = Some(buf);
        assert!(
            stream
                .poll_write_records(&mut cx, &mut lent, &records)
                .is_pending()
        );
        assert!(
            lent.is_some(),
            "the buffer stays with the writer while earlier records wait"
        );
        let reader = tokio::spawn(async move {
            let mut keys = Keys::new(suite, vec![2; suite.hash.len()]);
            let mut sizes = Vec::new();
            let mut plain = Vec::new();
            while plain.len() < expected.len() {
                let mut header = [0; HEADER];
                peer.read_exact(&mut header).await.unwrap();
                let mut sealed = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                peer.read_exact(&mut sealed).await.unwrap();
                let (kind, count) = keys.open(&header, &mut sealed).unwrap();
                assert_eq!(kind, APPLICATION_DATA);
                sizes.push(count);
                plain.extend_from_slice(&sealed[..count]);
            }
            assert!(
                plain == expected,
                "plaintext differs from {} bytes sent",
                expected.len()
            );
            sizes
        });
        std::future::poll_fn(|cx| stream.poll_write_records(cx, &mut lent, &records))
            .await
            .unwrap();
        assert!(lent.is_none());
        stream.write_all(b"after").await.unwrap();
        stream.flush().await.unwrap();
        assert!(
            stream.batch.lent.is_none(),
            "a sent buffer goes back to its pool"
        );
        assert_eq!(reader.await.unwrap(), [6, MAX_PLAINTEXT, 1, 5000, 5]);
    }

    #[tokio::test]
    async fn a_sent_write_keeps_no_storage_without_a_flush() {
        use tokio::io::AsyncWriteExt;
        let (io, _peer) = tokio::io::duplex(1024);
        let mut stream = TlsStream::new(io, Incoming::default(), done(false, MAX_PLAINTEXT));
        stream.write_all(b"request").await.unwrap();
        assert_eq!(stream.outgoing.capacity(), 0);
    }

    #[test]
    fn a_recycled_batch_is_handed_out_at_the_length_asked_for() {
        recycle_buffer(vec![1; RECORDS_PER_WRITE * Batch::stride(MAX_PLAINTEXT)]);
        assert_eq!(take_buffer(4096).len(), 4096);
    }

    #[test]
    fn partial_ticket_is_preserved_then_its_storage_is_released() {
        let mut stream = TlsStream::new((), Incoming::default(), done(false, MAX_PLAINTEXT));
        let mut message = vec![NEW_SESSION_TICKET, 0, 16, 0];
        message.resize(4100, 7);
        stream.messages.extend_from_slice(&message[..2000]);
        stream.post_handshake().unwrap();
        assert_eq!(stream.messages, message[..2000]);
        stream.messages.extend_from_slice(&message[2000..]);
        stream.post_handshake().unwrap();
        assert_eq!(stream.messages.capacity(), 0);
    }

    #[test]
    fn large_reads_are_bounded_per_process() {
        let mut held = Vec::new();
        while held.len() <= MAX_LARGE {
            let mut incoming = Incoming::default();
            let room = incoming.spare_for_data().len();
            if !incoming.large {
                assert!(room < LARGE_READ, "a small buffer read {room} bytes");
                break;
            }
            assert_eq!(room, LARGE_READ);
            held.push(incoming);
        }
        assert!(
            !held.is_empty() && held.len() < MAX_LARGE + 1,
            "{} large buffers held at once",
            held.len()
        );
        // All of them: the streams of other tests in the process would take a single one first.
        held.iter_mut().for_each(Incoming::release_if_empty);
        let mut next = Incoming::default();
        next.spare_for_data();
        assert!(next.large, "a released large buffer is not taken again");
    }

    #[test]
    fn incomplete_records_keep_their_bytes_when_idle() {
        let mut incoming = Incoming::default();
        assert_eq!(incoming.buf.capacity(), 0);
        incoming.spare()[..3].copy_from_slice(&[23, 3, 3]);
        incoming.filled(3);
        incoming.release_if_empty();
        assert_eq!(&incoming.buf[..3], &[23, 3, 3]);
        assert_eq!(incoming.end, 3);
        incoming.start = incoming.end;
        incoming.release_if_empty();
        assert_eq!(
            (incoming.buf.capacity(), incoming.start, incoming.end),
            (0, 0, 0)
        );
    }

    #[tokio::test]
    async fn fragmented_tls_records_survive_pending_and_release_idle_storage() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (io, mut peer) = tokio::io::duplex(4096);
        let mut stream = TlsStream::new(io, Incoming::default(), done(false, MAX_PLAINTEXT));
        let mut keys = Keys::new(SUITES[0], vec![1; SUITES[0].hash.len()]);
        let payload = b"a fragmented encrypted TLS record";
        let mut sealed = Vec::new();
        keys.seal(APPLICATION_DATA, payload, &mut sealed);
        peer.write_all(&sealed[..3]).await.unwrap();
        let mut bytes = [0; 128];
        std::future::poll_fn(|cx| {
            let mut read = ReadBuf::new(&mut bytes);
            assert!(Pin::new(&mut stream).poll_read(cx, &mut read).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(stream.incoming.end, 3);
        peer.write_all(&sealed[3..]).await.unwrap();
        stream
            .read_exact(&mut bytes[..payload.len()])
            .await
            .unwrap();
        assert_eq!(&bytes[..payload.len()], payload);
        std::future::poll_fn(|cx| {
            let mut read = ReadBuf::new(&mut bytes);
            assert!(Pin::new(&mut stream).poll_read(cx, &mut read).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(
            stream.incoming.buf.capacity(),
            0,
            "idle TLS retains no record buffer"
        );
    }

    #[test]
    fn only_a_peers_limit_stops_kernel_tx() {
        let plain: TlsStream<()> =
            TlsStream::new((), Incoming::default(), done(false, MAX_PLAINTEXT));
        assert!(!plain.peer_limit());
        // Our own smaller records, for a protocol that asked for them, are not a peer's limit.
        let small: TlsStream<()> = TlsStream::new((), Incoming::default(), done(false, 1024));
        assert!(!small.peer_limit());
        let limited: TlsStream<()> = TlsStream::new((), Incoming::default(), done(true, 1024));
        assert!(limited.peer_limit());
    }

    #[test]
    fn a_key_update_needs_the_secrets_a_rustls_connection_keeps() {
        let suite = SUITES[0];
        let keys = Keys::new(suite, vec![9; suite.hash.len()]);
        assert!(
            keys.next().is_some(),
            "keys from this crate keep the secret"
        );
        let taken = Keys::from_key(suite, keys.raw_key().to_vec(), keys.iv, 0);
        assert!(
            taken.next().is_none(),
            "keys taken from rustls need the secret found"
        );
        assert!(!taken.derives(&[7; 32]));
        assert!(Keys::from_key(suite, keys.raw_key().to_vec(), keys.iv, 0).derives(&[9; 32]));
        // The secret has to be the one these keys were made from.
        let mut secret = vec![9; suite.hash.len()];
        secret[0] ^= 1;
        assert!(!taken.derives(&secret));
    }
}
