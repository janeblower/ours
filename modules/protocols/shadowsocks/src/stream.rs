//! A Shadowsocks stream: chunk framing on both directions, with the handshake written before the
//! first payload and the response read off the front on a client.
//!
//! A client opens a connection with a salt, then its request. Legacy AEAD writes the destination
//! as the first payload chunk; 2022 writes a fixed header chunk and a variable one, carrying the
//! destination and padding. A server answers with its own salt and, in 2022, a fixed header
//! echoing the client's salt. Both then carry the stream in chunks.

use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use ours_api::stream::{ReadForm, ReadRanges, Splice, WriteForm, WriteFrom, WriteRecords};
use ours_bufpool::{Buf, RecordRoom};
use ours_net_sys::ReadInto;
use ours_wire::addr::{self, Variant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::crypto::{self, Cipher, MAX_PAYLOAD, Nonce, REQUEST_FIXED, TAG, sealed_len};
use crate::method::Method;

/// What the relay copies at a time. A read opens chunks where they lie in its buffer when two of
/// the largest fit, whatever the method: a legacy peer may send chunks longer than it should.
/// The cut-off chunk a read leaves goes in front of the next, which still takes 256 KiB.
const COPY_SIZE: usize = 320 * 1024;

/// The most chunks one write seals in a buffer of the relay's.
const CHUNKS_PER_WRITE: usize = 16;

/// The most padding a 2022 client adds to its request: `MaxPaddingLength`.
pub const MAX_PADDING: usize = 900;

pub const HEADER_CLIENT: u8 = 0;
pub const HEADER_SERVER: u8 = 1;

/// How far a peer's timestamp may be from ours, in seconds, as `sing-shadowsocks` allows.
pub const TIMESTAMP_TOLERANCE: u64 = 30;

type CachedBuffers = std::cell::RefCell<Vec<Vec<u8>>>;

thread_local! {
    static INPUT_BUFFERS: CachedBuffers = const { std::cell::RefCell::new(Vec::new()) };
    static OUTPUT_BUFFERS: CachedBuffers = const { std::cell::RefCell::new(Vec::new()) };
}

fn take_buffer(pool: &'static std::thread::LocalKey<CachedBuffers>, needed: usize) -> Vec<u8> {
    let mut buffer = pool.with(|buffers| {
        let mut buffers = buffers.borrow_mut();
        let index = buffers
            .iter()
            .enumerate()
            .filter(|(_, b)| b.capacity() >= needed)
            .min_by_key(|(_, b)| b.capacity())
            .map(|(i, _)| i);
        match index {
            Some(index) => buffers.swap_remove(index),
            None => buffers.pop().unwrap_or_default(),
        }
    });
    if buffer.capacity() < needed {
        buffer.reserve(needed.saturating_sub(buffer.len()));
    }
    buffer
}

fn recycle_buffer(pool: &'static std::thread::LocalKey<CachedBuffers>, buffer: Vec<u8>) {
    if buffer.capacity() == 0 || buffer.capacity() > 2 * COPY_SIZE {
        return;
    }
    pool.with(|buffers| {
        let mut buffers = buffers.borrow_mut();
        if buffers.len() < 2 {
            buffers.push(buffer);
        }
    });
}

pub const ERR_BAD_HEADER_TYPE: &str = "bad header type";
pub const ERR_BAD_TIMESTAMP: &str = "bad timestamp";
pub const ERR_BAD_SALT: &str = "bad request salt";
pub const ERR_SALT_REUSED: &str = "salt not unique";
pub const ERR_NO_PADDING: &str = "bad request: missing payload or padding";
pub const ERR_BAD_PADDING: &str = "bad request: damaged padding";

/// What a server needs to answer: the request salt, and the cipher and counter its first chunk
/// was read with.
pub struct ServerRead {
    pub salt: Vec<u8>,
    pub cipher: Cipher,
    pub nonce: Nonce,
    /// Bytes read past the request: the connection's first chunk, still sealed.
    pub rest: Vec<u8>,
}

enum Stage {
    /// A client whose request goes out with the first write. Legacy AEAD's first chunk is the
    /// destination followed by whatever the caller writes, so `first` waits for that write.
    Client {
        head: Vec<u8>,
        first: Option<Vec<u8>>,
    },
    Open,
}

/// What a server owes the client before its payload: nothing, a salt, or a salt and a header.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Response {
    None,
    /// Legacy AEAD: a fresh salt, whose cipher seals every chunk that follows.
    Legacy,
    /// 2022: a fresh salt and a fixed header announcing the first payload chunk, which is raw.
    S2022,
}

/// The handshake a side reads before payload. Each variant is where the read stopped, so a
/// pending read resumes at the same place instead of taking the salt again.
enum Handshake {
    /// A 2022 client reads the server's salt, then its fixed header echoing the salt it sent.
    Response {
        expected_salt: Vec<u8>,
    },
    /// The salt is in `read_cipher`; the fixed header is still to come.
    ResponseFixed {
        expected_salt: Vec<u8>,
    },
    /// The header announced a payload chunk, which is still to come.
    ResponsePayload {
        len: usize,
        nonce: Nonce,
    },
    /// A legacy client reads the server's salt and nothing more.
    Legacy,
    Done,
}

pub struct Stream {
    inner: ours_api::Stream,
    method: Arc<Method>,
    /// Bytes a sniffer put back, which the next reads return before anything else.
    early: Vec<u8>,
    early_at: usize,
    /// A 2022 server's PSK, or a client's last PSK.
    psk: Vec<u8>,
    stage: Stage,
    handshake: Handshake,
    write_cipher: Option<Cipher>,
    write_nonce: Nonce,
    read_cipher: Option<Cipher>,
    read_nonce: Nonce,
    /// Sealed bytes read from the conn and not yet opened. `input.len()` is the whole allocation,
    /// kept equal to its capacity so a read never has to zero the region again; `input_len` is
    /// the end of what was read and `input_at` where the next chunk starts.
    input: Vec<u8>,
    input_len: usize,
    input_at: usize,
    /// Where the plaintext being handed out ends in `input`; `input_at` moves as it is read.
    payload_end: usize,
    /// Where the next chunk starts once that plaintext is gone: the sealed chunk's tag sits
    /// between the two.
    payload_next: usize,
    /// A chunk whose length is read and whose payload is still to come. A socket may hand out the
    /// length before the rest of the chunk; without this, a read that resumes would take the
    /// payload's first bytes for a new length.
    chunk_len: Option<usize>,
    /// What a write has taken and not yet passed on.
    out: Vec<u8>,
    out_at: usize,
    /// Chunks sealed where a socket read them, still to be sent after `out`.
    lent: Option<Buf>,
    /// The server side of the connection: its response begins with a salt and, in 2022, a header.
    response: Response,
    request_salt: Vec<u8>,
    closed: bool,
}

impl Stream {
    /// A client stream: the request goes out with the first write, or at flush.
    pub fn client(
        inner: ours_api::Stream,
        method: impl Into<Arc<Method>>,
        destination: &ours_api::Destination,
    ) -> io::Result<Stream> {
        let method: Arc<Method> = method.into();
        let salt_len = method.salt_len();
        let mut salt = vec![0u8; salt_len];
        fill_random(&mut salt)?;
        Stream::client_with_salt(inner, method, destination, salt)
    }

    /// A client with the salt it is given, for replaying a recorded exchange.
    pub fn client_with_salt(
        inner: ours_api::Stream,
        method: impl Into<Arc<Method>>,
        destination: &ours_api::Destination,
        salt: Vec<u8>,
    ) -> io::Result<Stream> {
        let method: Arc<Method> = method.into();
        let psk = method.client_psk().to_vec();
        let cipher = method.stream_cipher(&psk, &salt);
        let mut head = salt.clone();
        let mut write_nonce = Nonce::new(cipher.nonce_len());
        let (handshake, first) = match method.as_ref() {
            Method::Legacy { .. } => {
                let mut request = Vec::with_capacity(destination.written_len(Variant::SHADOWSOCKS));
                destination.write(Variant::SHADOWSOCKS, &mut request)?;
                (Handshake::Legacy, Some(request))
            }
            Method::S2022 { .. } => {
                append_identities(&mut head, &method, &salt)?;
                append_2022_request(
                    &mut head,
                    destination,
                    &cipher,
                    &mut write_nonce,
                    method.timestamp(),
                )?;
                (
                    Handshake::Response {
                        expected_salt: salt,
                    },
                    None,
                )
            }
        };
        Ok(Stream {
            write_nonce,
            read_nonce: Nonce::new(method.nonce_len()),
            inner,
            method,
            early: Vec::new(),
            early_at: 0,
            psk,
            stage: Stage::Client { head, first },
            handshake,
            write_cipher: Some(cipher),
            read_cipher: None,
            input: Vec::new(),
            input_len: 0,
            input_at: 0,
            payload_end: 0,
            payload_next: 0,
            chunk_len: None,
            out: Vec::new(),
            out_at: 0,
            lent: None,
            response: Response::None,
            request_salt: Vec::new(),
            closed: false,
        })
    }

    /// A server stream, once its request has been read; `rest` is what was read past it.
    pub fn server(
        inner: ours_api::Stream,
        method: impl Into<Arc<Method>>,
        psk: Vec<u8>,
        read: ServerRead,
    ) -> Stream {
        let method: Arc<Method> = method.into();
        let response = if method.is_2022() {
            Response::S2022
        } else {
            Response::Legacy
        };
        let ServerRead {
            salt,
            cipher,
            nonce,
            rest,
        } = read;
        let input_len = rest.len();
        Stream {
            write_nonce: Nonce::new(method.nonce_len()),
            read_nonce: nonce,
            inner,
            method,
            early: Vec::new(),
            early_at: 0,
            psk,
            stage: Stage::Open,
            handshake: Handshake::Done,
            write_cipher: None,
            read_cipher: Some(cipher),
            input: rest,
            input_len,
            input_at: 0,
            payload_end: 0,
            payload_next: 0,
            chunk_len: None,
            out: Vec::new(),
            out_at: 0,
            lent: None,
            response,
            request_salt: salt,
            closed: false,
        }
    }
}

/// The 2022 request: a fixed chunk with the timestamp and the variable header's length, then the
/// variable one with the destination and padding. Any payload follows as ordinary chunks.
fn append_2022_request(
    head: &mut Vec<u8>,
    destination: &ours_api::Destination,
    cipher: &Cipher,
    nonce: &mut Nonce,
    now: u64,
) -> io::Result<()> {
    let padding_len = (random_u16()? as usize % MAX_PADDING) + 1;
    let mut variable =
        Vec::with_capacity(destination.written_len(Variant::SHADOWSOCKS) + 2 + padding_len);
    destination.write(Variant::SHADOWSOCKS, &mut variable)?;
    variable.extend_from_slice(&(padding_len as u16).to_be_bytes());
    variable.resize(variable.len() + padding_len, 0);

    let mut fixed = Vec::with_capacity(REQUEST_FIXED);
    fixed.push(HEADER_CLIENT);
    fixed.extend_from_slice(&now.to_be_bytes());
    let variable_len = u16::try_from(variable.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "request too long"))?;
    fixed.extend_from_slice(&variable_len.to_be_bytes());
    // The 2022 header chunks carry no length prefix: their sizes are known, and a reader takes
    // them raw, as `shadowaead_2022`'s `ReadExternalChunk` and `ReadWithLength` do.
    head.extend_from_slice(&cipher.seal(nonce.as_slice(), &fixed));
    nonce.increase();
    head.extend_from_slice(&cipher.seal(nonce.as_slice(), &variable));
    nonce.increase();
    Ok(())
}

/// The identity headers of a multi-user client, one per PSK before the last: the next PSK's hash,
/// sealed under a subkey that PSK and the salt derive, as `writeExtendedIdentityHeaders` does.
fn append_identities(head: &mut Vec<u8>, method: &Method, salt: &[u8]) -> io::Result<()> {
    let psks = method.psks();
    if psks.len() < 2 {
        return Ok(());
    }
    let Some(method_2022) = method.method_2022() else {
        return Ok(());
    };
    let key_len = method.salt_len();
    for pair in psks.windows(2) {
        let subkey = crypto::identity_subkey(&pair[0], salt, key_len);
        let block = crypto::Block::new(method_2022, &subkey).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "identity headers need an AES method",
            )
        })?;
        let mut header = crypto::psk_hash(&pair[1]);
        block.encrypt(&mut header);
        head.extend_from_slice(&header);
    }
    Ok(())
}

pub fn fill_random(bytes: &mut [u8]) -> io::Result<()> {
    getrandom::fill(bytes).map_err(|error| io::Error::other(format!("random: {error}")))
}

fn random_u16() -> io::Result<u16> {
    let mut bytes = [0u8; 2];
    fill_random(&mut bytes)?;
    Ok(u16::from_be_bytes(bytes))
}

/// An address that cannot be one, as Shadowsocks words it.
pub fn address_error(error: addr::Error) -> io::Error {
    match error {
        addr::Error::UnknownType(family) => invalid(format!("unknown address family: {family}")),
        error => invalid(error.to_string()),
    }
}

pub fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Splits `data` into chunks no larger than `max`, as evenly as it divides: a write of a legacy
/// chunk and one more byte becomes two half chunks rather than a full one and a byte, which
/// would cost a whole extra chunk and write for that byte.
fn split(data: &[u8], max: usize) -> std::slice::Chunks<'_, u8> {
    let count = data.len().div_ceil(max).max(1);
    let size = data.len().div_ceil(count).max(1);
    data.chunks(size)
}

/// Checks a 2022 header's type and timestamp.
pub fn check_header(header: &[u8], expected: u8, now: u64) -> io::Result<()> {
    if header.first() != Some(&expected) {
        return Err(invalid(ERR_BAD_HEADER_TYPE));
    }
    let Some(epoch) = header.get(1..9) else {
        return Err(invalid("header too short"));
    };
    let epoch = u64::from_be_bytes(epoch.try_into().expect("eight bytes"));
    if now.abs_diff(epoch) > TIMESTAMP_TOLERANCE {
        return Err(invalid(ERR_BAD_TIMESTAMP));
    }
    Ok(())
}

impl Stream {
    fn release_handshake_material(&mut self) {
        if self.psk.is_empty() && self.request_salt.is_empty() {
            return;
        }
        if self.read_cipher.is_some()
            && self.write_cipher.is_some()
            && matches!(self.handshake, Handshake::Done)
            && self.response == Response::None
        {
            self.psk = Vec::new();
            self.request_salt = Vec::new();
        }
    }

    /// How many sealed bytes `input` holds from `input_at`.
    fn buffered(&self) -> usize {
        self.input_len - self.input_at
    }

    /// Makes room for `need` more sealed bytes after what `input` holds. The space before
    /// `input_at` is reused first, and the buffer only grows when a chunk needs more than it has.
    fn reserve_input(&mut self, need: usize) {
        if self.input.is_empty() {
            self.input = take_buffer(&INPUT_BUFFERS, need);
        }
        if self.input.len() - self.input_len >= need {
            return;
        }
        if self.input_at > 0 {
            let held = self.buffered();
            let shifted = self.input_at;
            self.input.copy_within(shifted..self.input_len, 0);
            self.input_len = held;
            self.payload_end = self.payload_end.saturating_sub(shifted);
            self.payload_next = self.payload_next.saturating_sub(shifted);
            self.input_at = 0;
            if self.input.len() - self.input_len >= need {
                return;
            }
        }
        // Grow once to a whole capacity and keep the length there: neither the zeroing nor the
        // allocation happens again while the stream is steady.
        self.input.reserve(need);
        let capacity = self.input.capacity();
        self.input.resize(capacity, 0);
    }

    /// Reads more of the conn into `input` until it holds `need` sealed bytes from `input_at`.
    fn poll_fill(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<()>> {
        loop {
            let have = self.buffered();
            if have >= need {
                return Poll::Ready(Ok(()));
            }
            self.reserve_input(need - have);
            let start = self.input_len;
            let mut read = ReadBuf::new(&mut self.input[start..]);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read))?;
            let count = read.filled().len();
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.input_len += count;
        }
    }

    /// Ensures the `count` sealed bytes at `input_at` are in `input`, reading more as needed.
    /// Bytes read past the chunk stay for the next one.
    fn poll_exact(&mut self, cx: &mut Context<'_>, count: usize) -> Poll<io::Result<()>> {
        ready!(self.poll_fill(cx, count))?;
        Poll::Ready(Ok(()))
    }

    /// Opens the `count` sealed bytes at `input_at` with `cipher`, and moves past them. Returns
    /// the plaintext's length; the plaintext lies at `input_at` until the caller moves the offset
    /// over it.
    fn open_at(&mut self, cipher: &Cipher, nonce: &mut Nonce, count: usize) -> io::Result<usize> {
        let start = self.input_at;
        let end = start + count;
        crypto::open_payload_in_place(cipher, nonce, &mut self.input[start..end])
    }

    /// Gives the read buffer back when a read finds nothing to hand out and nothing is left
    /// buffered, which is a connection waiting: an idle stream holds a read's worth at most.
    fn release_idle_input(&mut self) {
        // The first request's random padding must not leave an output allocation on
        // every idle client. In-flight writes remain owned until completely sent.
        if self.out.is_empty() {
            recycle_buffer(&OUTPUT_BUFFERS, std::mem::take(&mut self.out));
        }
        if self.input_at < self.input_len || self.payload_end > self.input_at {
            return;
        }
        recycle_buffer(&INPUT_BUFFERS, std::mem::take(&mut self.input));
        self.input_at = 0;
        self.input_len = 0;
        self.payload_end = 0;
        self.payload_next = 0;
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let handshake = std::mem::replace(&mut self.handshake, Handshake::Done);
            match handshake {
                Handshake::Done => {
                    self.handshake = Handshake::Done;
                    return Poll::Ready(Ok(()));
                }
                Handshake::Legacy => {
                    let salt_len = self.method.salt_len();
                    match self.poll_exact(cx, salt_len) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => {
                            self.handshake = Handshake::Legacy;
                            return Poll::Pending;
                        }
                    }
                    let salt = self.input[self.input_at..self.input_at + salt_len].to_vec();
                    self.input_at += salt_len;
                    let cipher = self.method.stream_cipher(&self.psk, &salt);
                    self.read_nonce = Nonce::new(cipher.nonce_len());
                    self.read_cipher = Some(cipher);
                }
                Handshake::Response { expected_salt } => {
                    let salt_len = self.method.salt_len();
                    match self.poll_exact(cx, salt_len) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => {
                            self.handshake = Handshake::Response { expected_salt };
                            return Poll::Pending;
                        }
                    }
                    let salt = self.input[self.input_at..self.input_at + salt_len].to_vec();
                    self.input_at += salt_len;
                    let cipher = self.method.stream_cipher(&self.psk, &salt);
                    self.read_nonce = Nonce::new(cipher.nonce_len());
                    self.read_cipher = Some(cipher);
                    self.handshake = Handshake::ResponseFixed { expected_salt };
                }
                Handshake::ResponseFixed { expected_salt } => {
                    let Some(cipher) = self.read_cipher.clone() else {
                        return Poll::Ready(Err(io::Error::other("shadowsocks: no read cipher")));
                    };
                    let salt_len = self.method.salt_len();
                    let fixed_len = 1 + 8 + salt_len + 2;
                    match self.poll_exact(cx, fixed_len + TAG) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => {
                            self.handshake = Handshake::ResponseFixed { expected_salt };
                            return Poll::Pending;
                        }
                    }
                    let mut nonce = self.read_nonce;
                    let start = self.input_at;
                    let len = self.open_at(&cipher, &mut nonce, fixed_len + TAG)?;
                    let fixed = &self.input[start..start + len];
                    check_header(fixed, HEADER_SERVER, self.method.timestamp())?;
                    if fixed[9..9 + salt_len] != expected_salt[..] {
                        return Poll::Ready(Err(invalid(ERR_BAD_SALT)));
                    }
                    // The payload the fixed header announces is a raw chunk: it carries no length
                    // of its own, as `shadowaead_2022`'s server writes it.
                    let payload_len = usize::from(u16::from_be_bytes([
                        fixed[9 + salt_len],
                        fixed[10 + salt_len],
                    ]));
                    self.input_at = start + fixed_len + TAG;
                    self.read_nonce = nonce;
                    if payload_len == 0 {
                        continue;
                    }
                    match self.poll_exact(cx, payload_len + TAG) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => {
                            // The fixed header is already consumed; the payload is all that is
                            // left, and `ResponseFixed` would read the header again.
                            self.handshake = Handshake::ResponsePayload {
                                len: payload_len,
                                nonce,
                            };
                            return Poll::Pending;
                        }
                    }
                    let mut nonce = self.read_nonce;
                    let start = self.input_at;
                    let len = self.open_at(&cipher, &mut nonce, payload_len + TAG)?;
                    self.payload_end = start + len;
                    self.payload_next = start + payload_len + TAG;
                    self.read_nonce = nonce;
                }
                Handshake::ResponsePayload {
                    len: payload_len,
                    nonce,
                } => {
                    let Some(cipher) = self.read_cipher.clone() else {
                        return Poll::Ready(Err(io::Error::other("shadowsocks: no read cipher")));
                    };
                    match self.poll_exact(cx, payload_len + TAG) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => {
                            self.handshake = Handshake::ResponsePayload {
                                len: payload_len,
                                nonce,
                            };
                            return Poll::Pending;
                        }
                    }
                    let mut nonce = nonce;
                    let start = self.input_at;
                    let len = self.open_at(&cipher, &mut nonce, payload_len + TAG)?;
                    self.payload_end = start + len;
                    self.payload_next = start + payload_len + TAG;
                    self.read_nonce = nonce;
                }
            }
        }
    }

    /// Reads one whole chunk with `cipher`, leaving its plaintext at `input_at` and `payload_end`
    /// past it. The length chunk's nonce step and the length itself are kept across a pending
    /// read: only once the payload has arrived does the next read start at the counter the
    /// payload left.
    fn poll_chunk(&mut self, cx: &mut Context<'_>, cipher: &Cipher) -> Poll<io::Result<()>> {
        let length = match self.chunk_len {
            Some(length) => length,
            None => {
                ready!(self.poll_exact(cx, 2 + TAG))?;
                let start = self.input_at;
                let mut nonce = self.read_nonce;
                let length = crypto::open_length_in_place(
                    cipher,
                    &mut nonce,
                    &mut self.input[start..start + 2 + TAG],
                );
                let length = match length {
                    Ok(length) => length,
                    Err(error) => return Poll::Ready(Err(error)),
                };
                self.input_at += 2 + TAG;
                self.read_nonce = nonce;
                self.chunk_len = Some(length);
                length
            }
        };
        ready!(self.poll_exact(cx, length + TAG))?;
        self.chunk_len = None;
        let mut nonce = self.read_nonce;
        let start = self.input_at;
        let len = match self.open_at(cipher, &mut nonce, length + TAG) {
            Ok(len) => len,
            Err(error) => return Poll::Ready(Err(error)),
        };
        self.payload_end = start + len;
        self.payload_next = start + length + TAG;
        self.read_nonce = nonce;
        // sing-shadowsocks reads an empty chunk as no data, and sing-box's sing-mux sends them.
        if len == 0 {
            self.input_at = self.payload_next;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let start = buf.filled().len();
        loop {
            if !matches!(this.handshake, Handshake::Done) {
                match this.poll_handshake(cx) {
                    Poll::Ready(Ok(())) => continue,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {
                        this.release_idle_input();
                        return Poll::Pending;
                    }
                }
            }
            this.release_handshake_material();
            if this.early_at < this.early.len() {
                let count = buf.remaining().min(this.early.len() - this.early_at);
                buf.put_slice(&this.early[this.early_at..this.early_at + count]);
                this.early_at += count;
                if this.early_at == this.early.len() {
                    this.early = Vec::new();
                    this.early_at = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.input_at < this.payload_end {
                let count = buf.remaining().min(this.payload_end - this.input_at);
                buf.put_slice(&this.input[this.input_at..this.input_at + count]);
                this.input_at += count;
                if this.input_at == this.payload_end {
                    this.input_at = this.payload_next;
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            let Some(cipher) = this.read_cipher.take() else {
                return Poll::Ready(Err(io::Error::other("shadowsocks: no read cipher")));
            };
            let chunk = this.poll_chunk(cx, &cipher);
            this.read_cipher = Some(cipher);
            // The stream has no end marker of its own: the conn ending between chunks is its end.
            if let Poll::Ready(Err(error)) = &chunk
                && error.kind() == io::ErrorKind::UnexpectedEof
                && this.chunk_len.is_none()
                && this.buffered() == 0
            {
                return Poll::Ready(Ok(()));
            }
            // A read hands out every chunk already received, not one: a legacy chunk is a
            // quarter of a 2022 one, and the copy would otherwise write each on its own. What
            // was handed out goes before an error, which the next read meets again.
            if buf.filled().len() > start && !matches!(chunk, Poll::Ready(Ok(()))) {
                return Poll::Ready(Ok(()));
            }
            if chunk.is_pending() {
                this.release_idle_input();
            }
            ready!(chunk)?;
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_send(cx))?;
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        this.out.clear();
        this.out_at = 0;
        match this.seal(data) {
            Ok(()) => Poll::Ready(Ok(data.len())),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // A client with nothing to send still owes the server its request.
        if matches!(this.stage, Stage::Client { .. }) && this.out.is_empty() {
            this.seal(&[])?;
        }
        ready!(this.poll_send(cx))?;
        // The reply may be the last action before this connection idles. A read
        // need not be polled again, so release the drained output here too.
        recycle_buffer(&OUTPUT_BUFFERS, std::mem::take(&mut this.out));
        this.release_handshake_material();
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // A server that wrote nothing still owes its response, or the client could not tell its
        // end from a conn cut before the handshake.
        if this.response != Response::None && this.out.is_empty() {
            this.seal(&[])?;
        }
        ready!(Pin::new(&mut *this).poll_flush(cx))?;
        this.closed = true;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl Stream {
    /// Writes out what is queued, then clears it.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(ours_api::stream::poll_drain(
            &mut self.inner,
            cx,
            &mut self.out,
            &mut self.out_at
        ))?;
        if let Some(lent) = &mut self.lent {
            while !lent.is_empty() {
                match Pin::new(&mut self.inner).poll_write(cx, lent) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    Poll::Ready(Ok(count)) => lent.advance(count),
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            self.lent = None;
        }
        Poll::Ready(Ok(()))
    }

    /// Whether writes are only chunks now: the request or response has gone out.
    fn writes_chunks(&self) -> bool {
        matches!(self.stage, Stage::Open)
            && self.response == Response::None
            && self.write_cipher.is_some()
            && !self.closed
    }

    /// Whether a read can open chunks in `buf` itself: nothing opened is waiting in `input`, and
    /// what is left of a chunk there fits in front of a whole one.
    fn reads_in_place(&self, buf: &[u8]) -> bool {
        matches!(self.handshake, Handshake::Done)
            && self.early_at == self.early.len()
            && self.payload_end <= self.input_at
            && self.read_cipher.is_some()
            && self.buffered() <= sealed_len(MAX_PAYLOAD)
            && buf.len() >= 2 * sealed_len(MAX_PAYLOAD)
    }

    /// Appends to `out` the bytes that carry `data`: the rest of the handshake first, then a
    /// chunk per piece.
    fn seal(&mut self, data: &[u8]) -> io::Result<()> {
        if self.out.capacity() == 0 {
            self.out = take_buffer(&OUTPUT_BUFFERS, data.len().saturating_add(2048));
            self.out.clear();
        }
        let mut body = data;
        if let Stage::Client { head, first } = &mut self.stage {
            self.out.extend_from_slice(head);
            if let Some(prefix) = first.take() {
                let mut request = Vec::with_capacity(prefix.len() + data.len());
                request.extend_from_slice(&prefix);
                if !data.is_empty() {
                    // The first chunk carries the destination and as much payload as fits. What
                    // does not fit follows as ordinary chunks: a caller's write is not bounded by
                    // a chunk, and the two-byte length would otherwise be overrun.
                    let room = self.method.max_payload() - prefix.len();
                    request.extend_from_slice(&data[..data.len().min(room)]);
                    body = &data[data.len().min(room)..];
                }
                let Some(cipher) = self.write_cipher.as_ref() else {
                    return Err(io::Error::other("shadowsocks: no write cipher"));
                };
                let mut nonce = self.write_nonce;
                crypto::seal_chunk_into(cipher, &mut nonce, &mut self.out, &request);
                self.write_nonce = nonce;
            }
            self.stage = Stage::Open;
        }
        match self.response {
            Response::None => {}
            Response::Legacy => {
                // The server's own salt goes first, and its cipher seals every chunk after.
                let salt_len = self.method.salt_len();
                let mut salt = vec![0u8; salt_len];
                fill_random(&mut salt)?;
                self.write_cipher = Some(self.method.stream_cipher(&self.psk, &salt));
                self.write_nonce =
                    Nonce::new(self.write_cipher.as_ref().expect("just set").nonce_len());
                self.out.extend_from_slice(&salt);
                self.response = Response::None;
            }
            Response::S2022 => {
                // A 2022 server's header goes out with the first payload, announcing its length.
                let (head, sent) = self.server_head(body)?;
                self.out.extend_from_slice(&head);
                body = &body[sent..];
            }
        }
        let Some(cipher) = self.write_cipher.as_ref() else {
            return Err(io::Error::other("shadowsocks: no write cipher"));
        };
        let mut nonce = self.write_nonce;
        for part in split(body, self.method.max_payload()) {
            crypto::seal_chunk_into(cipher, &mut nonce, &mut self.out, part);
        }
        self.write_nonce = nonce;
        Ok(())
    }

    /// Builds a 2022 server response header, its first payload chunk and the cipher the writes
    /// after them use. Both chunks are raw: the fixed one announces the payload's length.
    fn server_head(&mut self, payload: &[u8]) -> io::Result<(Vec<u8>, usize)> {
        let salt_len = self.method.salt_len();
        let mut salt = vec![0u8; salt_len];
        fill_random(&mut salt)?;
        let cipher = self.method.stream_cipher(&self.psk, &salt);
        let mut nonce = Nonce::new(cipher.nonce_len());
        let payload_len = payload.len().min(self.method.max_payload());
        let mut fixed = Vec::with_capacity(1 + 8 + salt_len + 2);
        fixed.push(HEADER_SERVER);
        fixed.extend_from_slice(&self.method.timestamp().to_be_bytes());
        fixed.extend_from_slice(&self.request_salt);
        fixed.extend_from_slice(&(payload_len as u16).to_be_bytes());
        let mut head = salt;
        head.extend_from_slice(&cipher.seal(nonce.as_slice(), &fixed));
        nonce.increase();
        if payload_len > 0 {
            head.extend_from_slice(&cipher.seal(nonce.as_slice(), &payload[..payload_len]));
            nonce.increase();
        }
        self.write_cipher = Some(cipher);
        self.write_nonce = nonce;
        self.response = Response::None;
        Ok((head, payload_len))
    }
}

impl Splice for Stream {
    fn copy_buffer_size(&self) -> Option<usize> {
        // A write seals as many chunks as it is given into one socket write, so the copy need
        // not stop at a legacy chunk.
        Some(COPY_SIZE)
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        // Every byte is a chunk under a counter, so neither direction can go to the kernel.
        ReadForm::Ranges(self)
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        let mut pending =
            Vec::with_capacity(self.early.len() - self.early_at + self.payload_end - self.input_at);
        pending.extend_from_slice(&self.early[self.early_at..]);
        pending.extend_from_slice(&self.input[self.input_at..self.payload_end]);
        pending
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        if self.writes_chunks() {
            WriteForm::Records(self)
        } else {
            WriteForm::Copy
        }
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        let mut head = std::mem::take(&mut self.out);
        if let Some(lent) = self.lent.take() {
            head.extend_from_slice(&lent);
        }
        head
    }

    fn put_back(&mut self, data: Vec<u8>) {
        // What sniffing read goes back in front of the early payload and of every chunk, as the
        // decrypted stream the caller reads.
        let mut combined = data;
        combined.extend_from_slice(&self.early[self.early_at..]);
        self.early = combined;
        self.early_at = 0;
    }
}

impl ReadRanges for Stream {
    /// Reads sealed chunks into `buf` and opens them there. Only a chunk cut off by the end of
    /// `buf` is copied, to be finished at the front of the next one.
    fn poll_read_ranges(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        data: &mut Vec<Range<usize>>,
    ) -> Poll<io::Result<usize>> {
        if !self.reads_in_place(buf) {
            let mut read = ReadBuf::new(buf);
            ready!(Pin::new(&mut *self).poll_read(cx, &mut read))?;
            let count = read.filled().len();
            if count > 0 {
                data.push(0..count);
            }
            return Poll::Ready(Ok(count));
        }
        let cipher = self.read_cipher.take().expect("checked by reads_in_place");
        let polled = self.read_in_place(cx, &cipher, buf, data);
        self.read_cipher = Some(cipher);
        polled
    }
}

impl Stream {
    fn read_in_place(
        &mut self,
        cx: &mut Context<'_>,
        cipher: &Cipher,
        buf: &mut [u8],
        data: &mut Vec<Range<usize>>,
    ) -> Poll<io::Result<usize>> {
        let first = data.len();
        let mut filled = self.buffered();
        buf[..filled].copy_from_slice(&self.input[self.input_at..self.input_len]);
        self.input_at = self.input_len;
        let mut at = 0;
        let mut end = None;
        loop {
            loop {
                let length = match self.chunk_len {
                    Some(length) => length,
                    None if filled - at >= 2 + TAG => {
                        let mut nonce = self.read_nonce;
                        let length = crypto::open_length_in_place(
                            cipher,
                            &mut nonce,
                            &mut buf[at..at + 2 + TAG],
                        )?;
                        self.read_nonce = nonce;
                        at += 2 + TAG;
                        self.chunk_len = Some(length);
                        length
                    }
                    None => break,
                };
                if filled - at < length + TAG {
                    break;
                }
                let mut nonce = self.read_nonce;
                let len = crypto::open_payload_in_place(
                    cipher,
                    &mut nonce,
                    &mut buf[at..at + length + TAG],
                )?;
                self.read_nonce = nonce;
                self.chunk_len = None;
                // sing-shadowsocks reads an empty chunk as no data, and sing-box's sing-mux sends
                // them.
                if len > 0 {
                    data.push(at..at + len);
                }
                at += length + TAG;
            }
            if end.is_some() {
                break;
            }
            if buf.len() - filled < sealed_len(MAX_PAYLOAD) {
                if data.len() > first {
                    break;
                }
                buf.copy_within(at..filled, 0);
                filled -= at;
                at = 0;
            }
            let mut spare = ReadBuf::new(&mut buf[filled..]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut spare) {
                Poll::Ready(Ok(())) if spare.filled().is_empty() => {
                    end = Some(match self.chunk_len.is_none() && filled == at {
                        true => Poll::Ready(Ok(0)),
                        false => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                    });
                }
                Poll::Ready(Ok(())) => filled += spare.filled().len(),
                Poll::Ready(Err(error)) => end = Some(Poll::Ready(Err(error))),
                Poll::Pending => end = Some(Poll::Pending),
            }
        }
        // What is cut off waits in `input` for the next read.
        let rest = filled - at;
        self.input_at = 0;
        self.input_len = 0;
        self.payload_end = 0;
        self.payload_next = 0;
        if rest > 0 {
            self.reserve_input(rest);
            self.input[..rest].copy_from_slice(&buf[at..filled]);
            self.input_len = rest;
        }
        // What was opened goes before the end of the stream or an error, which the next read
        // meets again, as `poll_read` does.
        match end {
            Some(end) if data.len() == first => {
                self.release_idle_input();
                end
            }
            _ => Poll::Ready(Ok(at)),
        }
    }
}

impl WriteRecords for Stream {
    fn record_room(&mut self) -> RecordRoom {
        RecordRoom {
            head: 2 + TAG,
            max: self.method.max_payload(),
            tail: TAG,
            count: CHUNKS_PER_WRITE,
        }
    }

    /// A layer over this stream that lays out records is sealed as a write is, by copy: the
    /// relay itself only fills them from a socket.
    fn poll_write_records(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut Option<Buf>,
        records: &[Range<usize>],
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        let lent = buf.take().expect("a buffer to write");
        let Some(cipher) = self.write_cipher.as_ref() else {
            return Poll::Ready(Err(io::Error::other("shadowsocks: no write cipher")));
        };
        let mut nonce = self.write_nonce;
        for record in records {
            for part in split(&lent[record.clone()], self.method.max_payload()) {
                crypto::seal_chunk_into(cipher, &mut nonce, &mut self.out, part);
            }
        }
        self.write_nonce = nonce;
        if let Poll::Ready(Err(error)) = self.poll_send(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }

    fn write_from(&mut self) -> Option<&mut dyn WriteFrom> {
        Some(self)
    }
}

impl WriteFrom for Stream {
    /// Reads a socket straight into chunks laid out in a buffer of the relay's and seals them
    /// there, sparing the copy of the plaintext into `out`.
    fn poll_write_from(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut dyn ReadInto,
    ) -> Poll<io::Result<Option<usize>>> {
        ready!(self.poll_send(cx))?;
        if !self.writes_chunks() {
            return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
        }
        let max = self.method.max_payload();
        let slot = sealed_len(max);
        loop {
            match source.poll_read_ready(cx) {
                Poll::Ready(ready) => ready?,
                Poll::Pending => return Poll::Ready(Ok(None)),
            }
            let mut buf = ours_bufpool::jumbo_stream_pool().get();
            let read = {
                let mut slots = buf.spare_mut().chunks_exact_mut(slot);
                let mut slices: [io::IoSliceMut<'_>; CHUNKS_PER_WRITE] =
                    std::array::from_fn(|_| match slots.next() {
                        Some(slot) => io::IoSliceMut::new(&mut slot[2 + TAG..2 + TAG + max]),
                        None => io::IoSliceMut::new(&mut []),
                    });
                source.read_into(&mut slices)
            };
            let read = match read {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                read => read?,
            };
            if read == 0 {
                return Poll::Ready(Ok(Some(0)));
            }
            let Some(cipher) = self.write_cipher.as_ref() else {
                return Poll::Ready(Err(io::Error::other("shadowsocks: no write cipher")));
            };
            // Every slot but the last is full, so the chunks lie one after another.
            let mut nonce = self.write_nonce;
            let spare = buf.spare_mut();
            let (mut at, mut left) = (0, read);
            while left > 0 {
                let len = left.min(max);
                crypto::seal_chunk_in_place(
                    cipher,
                    &mut nonce,
                    &mut spare[at..at + sealed_len(len)],
                );
                at += sealed_len(len);
                left -= len;
            }
            self.write_nonce = nonce;
            buf.commit(at);
            self.lent = Some(buf);
            if let Poll::Ready(Err(error)) = self.poll_send(cx) {
                return Poll::Ready(Err(error));
            }
            return Poll::Ready(Ok(Some(read)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::method::Method;
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn method(name: &str, password: &str) -> Method {
        Method::parse(name, password).unwrap()
    }

    fn psk_128() -> String {
        base64::engine::general_purpose::STANDARD.encode([7u8; 16])
    }

    #[test]
    fn splitting_preserves_bytes_and_balances_chunks_at_both_limits() {
        for max in [16 * 1024 - 1, 65535] {
            for len in [0, 1, max - 1, max, max + 1, 2 * max, 2 * max + 1] {
                let data: Vec<_> = (0..len).map(|i| i as u8).collect();
                let parts: Vec<_> = split(&data, max).collect();
                assert_eq!(parts.concat(), data);
                assert_eq!(parts.len(), len.div_ceil(max));
                assert!(
                    parts
                        .iter()
                        .all(|part| !part.is_empty() && part.len() <= max)
                );
                if let (Some(first), Some(last)) = (parts.first(), parts.last()) {
                    assert!(first.len() - last.len() < parts.len());
                }
            }
        }
    }

    /// A conn that hands out at most `split` bytes per read; when it `stalls`, every other read
    /// is pending first, waking the task as a socket would.
    struct Trickle {
        data: Vec<u8>,
        at: usize,
        split: usize,
        stalls: bool,
        stalled: bool,
    }

    impl AsyncRead for Trickle {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.stalls && !self.stalled {
                self.stalled = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.stalled = false;
            let left = self.data.len() - self.at;
            let count = buf.remaining().min(left).min(self.split);
            let (start, end) = (self.at, self.at + count);
            buf.put_slice(&self.data[start..end]);
            self.at = end;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Trickle {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Seals `sizes`-sized bodies as chunks, and returns the sealed stream and its plaintext.
    fn sealed_chunks(
        method: &Method,
        psk: &[u8],
        salt: &[u8],
        sizes: &[usize],
    ) -> (Vec<u8>, Vec<u8>) {
        let cipher = method.stream_cipher(psk, salt);
        let mut nonce = Nonce::new(cipher.nonce_len());
        let mut sealed = Vec::new();
        let mut plain = Vec::new();
        for (index, size) in sizes.iter().enumerate() {
            let body: Vec<u8> = (0..*size).map(|i| (i * 31 + index) as u8).collect();
            crypto::seal_chunk_into(&cipher, &mut nonce, &mut sealed, &body);
            plain.extend_from_slice(&body);
        }
        (sealed, plain)
    }

    #[tokio::test]
    async fn an_idle_client_releases_request_and_read_storage() {
        for (name, password) in [
            ("2022-blake3-aes-128-gcm", psk_128()),
            ("aes-256-gcm", "password".to_string()),
        ] {
            let (local, _peer) = tokio::io::duplex(4096);
            let destination = ours_api::Destination::Socket("127.0.0.1:443".parse().unwrap());
            let mut stream = Stream::client(
                ours_api::Stream::Boxed(Box::new(local)),
                method(name, &password),
                &destination,
            )
            .unwrap();
            stream.write_all(b"x").await.unwrap();
            stream.flush().await.unwrap();
            let mut bytes = [0; 32];
            std::future::poll_fn(|cx| {
                let mut read = ReadBuf::new(&mut bytes);
                assert!(Pin::new(&mut stream).poll_read(cx, &mut read).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(
                stream.out.capacity(),
                0,
                "{name}: flushed request is not retained"
            );
            assert_eq!(
                stream.input.capacity(),
                0,
                "{name}: empty input is not retained"
            );
        }
    }

    /// A server's last action before idling can be a write. There need not be
    /// another read poll to release the flushed reply's allocation.
    #[tokio::test]
    async fn an_idle_server_releases_a_flushed_reply_without_another_read() {
        for (name, password) in [
            ("2022-blake3-aes-128-gcm", psk_128()),
            ("aes-256-gcm", "password".to_string()),
        ] {
            let method = method(name, &password);
            let destination = ours_api::Destination::Socket("127.0.0.1:443".parse().unwrap());
            let (local, remote) = tokio::io::duplex(4096);
            let mut client = Stream::client(
                ours_api::Stream::Boxed(Box::new(local)),
                method.clone(),
                &destination,
            )
            .unwrap();
            client.write_all(b"request").await.unwrap();
            client.flush().await.unwrap();
            let mut remote = ours_api::Stream::Boxed(Box::new(remote));
            let request = crate::request::read_request(
                &mut remote,
                &method,
                &crate::replay::ReplayFilter::new(),
            )
            .await
            .unwrap();
            let mut server = Stream::server(
                remote,
                method.clone(),
                method.client_psk().to_vec(),
                request.read,
            );
            server.put_back(request.payload);
            let mut input = [0; 7];
            server.read_exact(&mut input).await.unwrap();
            assert_eq!(&input, b"request");
            assert_eq!(
                server.early.capacity(),
                0,
                "{name}: consumed first payload must not stay on an idle server"
            );
            std::future::poll_fn(|cx| {
                let mut read = ReadBuf::new(&mut input);
                assert!(Pin::new(&mut server).poll_read(cx, &mut read).is_pending());
                Poll::Ready(())
            })
            .await;
            server.write_all(b"reply").await.unwrap();
            server.flush().await.unwrap();
            assert_eq!(
                server.out.capacity(),
                0,
                "{name}: the last flushed reply must not remain allocated while idle"
            );
            assert!(
                server.psk.is_empty() && server.request_salt.is_empty(),
                "{name}: completed handshakes need no per-stream master-key/salt copy"
            );
            let mut reply = [0; 5];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"reply");
            server.write_all(b"again").await.unwrap();
            server.flush().await.unwrap();
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(
                &reply, b"again",
                "{name}: recycling must preserve cipher/nonce state"
            );
        }
    }

    /// A read resumes at every split point: whether the conn hands out one byte at a time or a
    /// whole chunk at once, the same plaintext comes out.
    #[tokio::test]
    async fn a_read_resumes_at_every_split_point() {
        for (name, password) in [
            ("2022-blake3-aes-128-gcm", psk_128()),
            ("aes-256-gcm", "password".to_string()),
        ] {
            let method = method(name, &password);
            let salt = vec![9u8; method.salt_len()];
            let psk = method.client_psk().to_vec();
            let (sealed, plain) = sealed_chunks(
                &method,
                &psk,
                &salt,
                &[1, 0, 5, 1500, 0, 16 * 1024 + 3, method.max_payload(), 0],
            );
            let splits = (1..=48).chain([255, 1024, 4096, 16 * 1024, 65535, sealed.len()]);
            for (split, stalls) in splits.flat_map(|split| [(split, false), (split, true)]) {
                let inner = Trickle {
                    data: sealed.clone(),
                    at: 0,
                    split,
                    stalls,
                    stalled: false,
                };
                let read = ServerRead {
                    salt: salt.clone(),
                    cipher: method.stream_cipher(&psk, &salt),
                    nonce: Nonce::new(12),
                    rest: Vec::new(),
                };
                let mut stream = Stream::server(
                    ours_api::Stream::Boxed(Box::new(inner)),
                    method.clone(),
                    psk.clone(),
                    read,
                );
                let mut seen = vec![0u8; plain.len()];
                let result = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    stream.read_exact(&mut seen),
                )
                .await;
                let case = format!("{name} at split {split}, stalls {stalls}");
                let read = result.unwrap_or_else(|_| panic!("{case}: no read"));
                read.unwrap_or_else(|error| panic!("{case}: {error}"));
                assert!(seen == plain, "{case}: plaintext differs");
            }
        }
    }

    /// One read takes every legacy chunk that has arrived, and the end that follows them comes
    /// with the next read as the end of the stream.
    #[tokio::test]
    async fn a_read_takes_every_chunk_received() {
        let method = method("aes-128-gcm", "password");
        let salt = vec![9u8; method.salt_len()];
        let psk = method.client_psk().to_vec();
        let max = method.max_payload();
        let (sealed, plain) = sealed_chunks(&method, &psk, &salt, &[max, max, 7]);
        let inner = Trickle {
            split: sealed.len(),
            data: sealed,
            at: 0,
            stalls: false,
            stalled: false,
        };
        let read = ServerRead {
            salt: salt.clone(),
            cipher: method.stream_cipher(&psk, &salt),
            nonce: Nonce::new(12),
            rest: Vec::new(),
        };
        let mut stream =
            Stream::server(ours_api::Stream::Boxed(Box::new(inner)), method, psk, read);
        let mut seen = vec![0u8; 64 * 1024];
        let count = stream.read(&mut seen).await.unwrap();
        assert_eq!(&seen[..count], &plain[..]);
        assert_eq!(stream.read(&mut seen).await.unwrap(), 0);
    }

    #[test]
    fn a_header_is_of_its_kind_and_within_30_seconds() {
        let now = 1_700_000_000u64;
        let header = |kind: u8, epoch: u64| [&[kind][..], &epoch.to_be_bytes()].concat();
        for epoch in [now - 30, now, now + 30] {
            assert!(check_header(&header(HEADER_CLIENT, epoch), HEADER_CLIENT, now).is_ok());
            assert!(check_header(&header(HEADER_SERVER, epoch), HEADER_CLIENT, now).is_err());
        }
        for epoch in [0, now - 31, now + 31, u64::MAX] {
            let error = check_header(&header(HEADER_CLIENT, epoch), HEADER_CLIENT, now);
            assert_eq!(error.unwrap_err().to_string(), ERR_BAD_TIMESTAMP, "{epoch}");
        }
        assert!(check_header(&header(HEADER_CLIENT, now)[..8], HEADER_CLIENT, now).is_err());
    }

    /// SIP022: the response names the salt of the request it answers, or a recorded response
    /// could answer another request.
    #[tokio::test]
    async fn a_response_to_another_request_is_refused() {
        let method = method("2022-blake3-aes-128-gcm", &psk_128());
        let destination = ours_api::Destination::Socket("127.0.0.1:443".parse().unwrap());
        for (echoed, accepted) in [(4u8, true), (3, false), (5, false)] {
            let salt = [6u8; 16];
            let cipher = method.stream_cipher(method.client_psk(), &salt);
            let mut nonce = Nonce::new(cipher.nonce_len());
            let fixed = [
                &[HEADER_SERVER][..],
                &method.timestamp().to_be_bytes(),
                &[echoed; 16],
                &5u16.to_be_bytes(),
            ]
            .concat();
            let mut response = salt.to_vec();
            cipher.seal_into(nonce.as_slice(), &mut response, &fixed);
            nonce.increase();
            cipher.seal_into(nonce.as_slice(), &mut response, b"reply");

            let (near, mut far) = tokio::io::duplex(1024);
            far.write_all(&response).await.unwrap();
            let mut client = Stream::client_with_salt(
                ours_api::Stream::Boxed(Box::new(near)),
                method.clone(),
                &destination,
                vec![4; 16],
            )
            .unwrap();
            let mut reply = [0; 5];
            match client.read_exact(&mut reply).await {
                Ok(_) => assert!(accepted && &reply == b"reply", "salt {echoed} was accepted"),
                Err(error) => {
                    assert!(!accepted, "{error}");
                    assert_eq!(error.to_string(), ERR_BAD_SALT);
                }
            }
        }
    }

    /// A server holding the key can seal any response header or chunk length: each prefix of a
    /// valid one, and each with a byte garbled, ends the read or is read, for every kind of method.
    #[test]
    fn hostile_responses_are_errors() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let destination = ours_api::Destination::Domain("example.com".into(), 443);
        let read = |method: &Method, request_salt: &[u8], response: Vec<u8>| {
            runtime.block_on(async {
                let inner = Trickle {
                    data: response,
                    at: 0,
                    split: usize::MAX,
                    stalls: false,
                    stalled: false,
                };
                let mut client = Stream::client_with_salt(
                    ours_api::Stream::Boxed(Box::new(inner)),
                    method.clone(),
                    &destination,
                    request_salt.to_vec(),
                )
                .unwrap();
                let mut out = Vec::new();
                let _ = client.read_to_end(&mut out).await;
                out
            })
        };
        let seal = |cipher: &Cipher, nonce: &mut Nonce, out: &mut Vec<u8>, data: &[u8]| {
            cipher.seal_into(nonce.as_slice(), out, data);
            nonce.increase();
        };

        let chacha = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        for method in [
            method("2022-blake3-aes-128-gcm", &psk_128()),
            method("2022-blake3-chacha20-poly1305", &chacha),
        ] {
            let request_salt = vec![4u8; method.salt_len()];
            let response_salt = vec![6u8; method.salt_len()];
            let response = |fixed: &[u8]| {
                let cipher = method.stream_cipher(method.client_psk(), &response_salt);
                let mut nonce = Nonce::new(cipher.nonce_len());
                let mut out = response_salt.clone();
                seal(&cipher, &mut nonce, &mut out, fixed);
                seal(&cipher, &mut nonce, &mut out, b"reply");
                crypto::seal_chunk_into(&cipher, &mut nonce, &mut out, b"more");
                out
            };
            let fixed = [
                &[HEADER_SERVER][..],
                &ours_clock::Clock::default().unix_seconds().to_be_bytes(),
                &request_salt,
                &5u16.to_be_bytes(),
            ]
            .concat();
            assert_eq!(read(&method, &request_salt, response(&fixed)), b"replymore");
            ours_testkit::hostile_inputs(&fixed, |fixed| {
                let _ = read(&method, &request_salt, response(fixed));
            });
        }

        let method = method("aes-256-gcm", "password");
        let salt = vec![6u8; method.salt_len()];
        let response = |length: &[u8]| {
            let cipher = method.stream_cipher(&[], &salt);
            let mut nonce = Nonce::new(cipher.nonce_len());
            let mut out = salt.clone();
            seal(&cipher, &mut nonce, &mut out, length);
            seal(&cipher, &mut nonce, &mut out, b"reply");
            out
        };
        assert_eq!(
            read(&method, &salt, response(&5u16.to_be_bytes())),
            b"reply"
        );
        ours_testkit::hostile_inputs(&5u16.to_be_bytes(), |length| {
            let _ = read(&method, &salt, response(length));
        });
    }

    #[tokio::test]
    async fn the_client_request_is_a_salt_and_two_raw_chunks() {
        let method = method("2022-blake3-aes-128-gcm", &psk_128());
        let (near, mut far) = tokio::io::duplex(65536);
        let destination = ours_api::Destination::Domain("example.com".into(), 443);
        let mut client = Stream::client(
            ours_api::Stream::Boxed(Box::new(near)),
            method,
            &destination,
        )
        .unwrap();
        // A client with nothing to say still owes its request; a flush sends it.
        tokio::io::AsyncWriteExt::flush(&mut client).await.unwrap();

        // The salt, then the fixed chunk: 11 bytes and its tag, with no length prefix.
        let mut head = vec![0u8; 16 + 11 + TAG];
        far.read_exact(&mut head).await.unwrap();
        let salt = &head[..16];
        let key = crate::crypto::session_subkey(&[7u8; 16], salt, 16);
        let cipher = crate::crypto::Method::Aes128.cipher(&key);
        let mut nonce = Nonce::new(12);
        let fixed = crate::crypto::open_payload(&cipher, &mut nonce, &head[16..]).unwrap();
        assert_eq!(fixed[0], HEADER_CLIENT);
        assert!(
            ours_clock::Clock::default()
                .unix_seconds()
                .abs_diff(u64::from_be_bytes(fixed[1..9].try_into().unwrap()))
                < 5
        );
        let variable_len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
        // The variable chunk follows, also raw, and its first bytes are the address.
        let mut variable = vec![0u8; variable_len + TAG];
        far.read_exact(&mut variable).await.unwrap();
        let plain = crate::crypto::open_payload(&cipher, &mut nonce, &variable).unwrap();
        assert_eq!(
            &plain[..13],
            &[
                3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm'
            ]
        );
        assert_eq!(u16::from_be_bytes([plain[13], plain[14]]), 443);
        let padding_len = usize::from(u16::from_be_bytes([plain[15], plain[16]]));
        assert!(padding_len > 0, "a request without payload is padded");
        assert_eq!(plain.len(), 15 + 2 + padding_len);
    }

    #[tokio::test]
    async fn a_legacy_client_writes_the_destination_first() {
        let method = method("aes-256-gcm", "password");
        let destination = ours_api::Destination::Socket("192.0.2.1:80".parse().unwrap());
        let (near, mut far) = tokio::io::duplex(65536);
        let mut client = Stream::client(
            ours_api::Stream::Boxed(Box::new(near)),
            method,
            &destination,
        )
        .unwrap();
        client.write_all(b"hello").await.unwrap();
        client.flush().await.unwrap();

        let mut salt = [0u8; 32];
        far.read_exact(&mut salt).await.unwrap();
        let cipher = Method::parse("aes-256-gcm", "password")
            .unwrap()
            .stream_cipher(&[], &salt);
        let mut nonce = Nonce::new(12);
        let mut length_chunk = [0u8; 2 + TAG];
        far.read_exact(&mut length_chunk).await.unwrap();
        let length = crate::crypto::open_length(&cipher, &mut nonce, &length_chunk).unwrap();
        let mut payload = vec![0u8; length + TAG];
        far.read_exact(&mut payload).await.unwrap();
        let plain = crate::crypto::open_payload(&cipher, &mut nonce, &payload).unwrap();
        assert_eq!(&plain[..7], &[1, 192, 0, 2, 1, 0x00, 0x50]);
        assert_eq!(&plain[7..], b"hello");
    }

    async fn tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
        let (near, far) = tokio::join!(near, listener.accept());
        (near.unwrap(), far.unwrap().0)
    }

    /// Relayed between sockets, both ends seal chunks where the socket read them and open them
    /// where they were read: what goes in comes out, both ways, for every family.
    #[tokio::test]
    async fn a_relay_seals_and_opens_chunks_in_place() {
        for (name, password) in [
            ("2022-blake3-aes-128-gcm", psk_128()),
            ("aes-128-gcm", "password".to_string()),
            ("chacha20-ietf-poly1305", "password".to_string()),
        ] {
            let method = method(name, &password);
            let destination = ours_api::Destination::Socket("127.0.0.1:443".parse().unwrap());
            let (near, far) = tcp_pair().await;
            let client =
                Stream::client(ours_api::Stream::Tcp(near), method.clone(), &destination).unwrap();
            let (mut app, app_in) = tcp_pair().await;
            ours_api::task::spawn(ours_relay::relay_stream(
                ours_api::Stream::Tcp(app_in),
                ours_api::Stream::Spliced(Box::new(client)),
            ));
            app.write_all(b"hello").await.unwrap();
            let mut far = ours_api::Stream::Tcp(far);
            let request = crate::request::read_request(
                &mut far,
                &method,
                &crate::replay::ReplayFilter::new(),
            )
            .await
            .unwrap();
            let mut server = Stream::server(
                far,
                method.clone(),
                method.client_psk().to_vec(),
                request.read,
            );
            server.put_back(request.payload);
            let mut hello = [0; 5];
            server.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello, b"hello");
            let (mut target, target_out) = tcp_pair().await;
            ours_api::task::spawn(ours_relay::relay_stream(
                ours_api::Stream::Spliced(Box::new(server)),
                ours_api::Stream::Tcp(target_out),
            ));

            let up: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
            let down: Vec<u8> = (0..3_000_000u32)
                .map(|i| (i * 13 + i / 241) as u8)
                .collect();
            let (mut app_read, mut app_write) = app.split();
            let (mut target_read, mut target_write) = target.split();
            let mut got_up = vec![0; up.len()];
            let mut got_down = vec![0; down.len()];
            let pool = ours_bufpool::jumbo_stream_pool();
            let peak = {
                let transfer = async {
                    tokio::try_join!(
                        app_write.write_all(&up),
                        target_read.read_exact(&mut got_up),
                        target_write.write_all(&down),
                        app_read.read_exact(&mut got_down),
                    )
                };
                tokio::pin!(transfer);
                let mut peak = 0;
                loop {
                    tokio::select! {
                        done = &mut transfer => {
                            done.unwrap();
                            break peak;
                        }
                        () = tokio::task::yield_now() => peak = peak.max(pool.in_use()),
                    }
                }
            };
            assert!(got_up == up, "{name}: upload differs");
            assert!(got_down == down, "{name}: download differs");
            // Two relays, each with a buffer a direction at most, whatever the amount relayed.
            assert!(peak <= 4, "{name}: {peak} relay buffers held at once");
            let idle = async {
                while pool.in_use() > 0 {
                    tokio::task::yield_now().await;
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(5), idle)
                .await
                .unwrap_or_else(|_| panic!("{name}: idle relays hold a buffer"));
            // Sampling may never catch a buffer held when writes never wait; one came back here.
            assert!(pool.cached() > 0, "{name}: the relays took no jumbo buffer");
        }
    }
}
