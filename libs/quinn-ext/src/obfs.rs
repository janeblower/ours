//! UDP sockets for quinn when the plain one will not do: datagrams under a protocol's
//! obfuscation, and a server port that changes.

use crate::lock;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use getrandom::SysRng;
use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand_core::{Rng, UnwrapErr};
use tokio::io::{Interest, ReadBuf};
use tokio::net::UdpSocket;

/// What a protocol does to every packet before it leaves and after it arrives.
pub trait Obfs: Send + Sync + 'static {
    /// Hands `send` the datagrams that carry `packet` on the wire, in order.
    fn seal(&self, packet: &[u8], send: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> io::Result<()>;

    /// Turns the datagram of `length` bytes from `from` at the start of `buf` into the packet it
    /// carries, moved to the start: its length. `None` for a datagram that cannot be one of this
    /// protocol's, or that leaves its packet incomplete.
    fn open(&self, from: SocketAddr, buf: &mut [u8], length: usize) -> Option<usize>;

    /// How many bytes every packet grows by, when each packet is one datagram of its own. Such a
    /// protocol is sealed segment by segment into one GSO send and opened from a GRO receive.
    fn overhead(&self) -> Option<usize> {
        None
    }

    /// Appends the datagram that carries `packet` to `out`; for a protocol with an overhead.
    fn seal_into(&self, packet: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.seal(packet, &mut |datagram| {
            out.extend_from_slice(datagram);
            Ok(())
        })
    }
}

/// Fills a salt from a per-thread pool of OS randomness, refilled one system call per 4 KiB
/// instead of one per packet.
fn fill_salt(salt: &mut [u8]) {
    thread_local!(static POOL: RefCell<([u8; 4096], usize)> = const { RefCell::new(([0; 4096], 4096)) });
    POOL.with_borrow_mut(|(pool, used)| {
        if *used + salt.len() > pool.len() {
            UnwrapErr(SysRng).fill_bytes(pool);
            *used = 0;
        }
        salt.copy_from_slice(&pool[*used..*used + salt.len()]);
        *used += salt.len();
    });
}

/// Writes `buf[from..]` XORed with the repeating `key` to `buf[to..]`, `to <= from`. Release
/// builds are linked with LTO at `opt-level = "s"`, which vectorizes no loop: the key is applied
/// a word at a time here, or a byte at a time it would be.
fn xor_within(buf: &mut [u8], from: usize, to: usize, key: &[u8; 32]) {
    let len = buf.len() - from;
    let (halves, _) = key.as_chunks::<16>();
    let words = [
        u128::from_ne_bytes(halves[0]),
        u128::from_ne_bytes(halves[1]),
    ];
    let whole = len / 16 * 16;
    for at in (0..whole).step_by(16) {
        let word: [u8; 16] = buf[from + at..from + at + 16].try_into().unwrap();
        let word = u128::from_ne_bytes(word) ^ words[at / 16 % 2];
        buf[to + at..to + at + 16].copy_from_slice(&word.to_ne_bytes());
    }
    for at in whole..len {
        buf[to + at] = buf[from + at] ^ key[at % 32];
    }
}

/// A random salt, then the packet XORed with a key of the salt.
fn xor_seal<const SALT: usize>(
    packet: &[u8],
    out: &mut Vec<u8>,
    key: impl FnOnce(&[u8]) -> [u8; 32],
) {
    let mut salt = [0u8; SALT];
    fill_salt(&mut salt);
    let key = key(&salt);
    out.extend_from_slice(&salt);
    let start = out.len();
    out.extend_from_slice(packet);
    xor_within(&mut out[start..], 0, 0, &key);
}

/// Undoes [`xor_seal`] and moves the packet to the start of `buf`.
fn xor_open<const SALT: usize>(
    buf: &mut [u8],
    length: usize,
    key: impl FnOnce(&[u8]) -> [u8; 32],
) -> Option<usize> {
    if length <= SALT {
        return None;
    }
    let key = key(&buf[..SALT]);
    xor_within(&mut buf[..length], SALT, 0, &key);
    Some(length - SALT)
}

/// Hysteria2's Salamander: a random salt, then the packet XORed with BLAKE2b-256 of the
/// password and the salt.
pub struct Salamander {
    password: Vec<u8>,
}

const SALT: usize = 8;

impl Salamander {
    pub fn new(password: &str) -> Salamander {
        Salamander {
            password: password.as_bytes().to_vec(),
        }
    }

    fn key(&self, salt: &[u8]) -> [u8; 32] {
        let mut hasher = Blake2b::<U32>::new();
        hasher.update(&self.password);
        hasher.update(salt);
        hasher.finalize().into()
    }
}

impl Obfs for Salamander {
    fn seal(&self, packet: &[u8], send: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        let mut sealed = Vec::with_capacity(SALT + packet.len());
        xor_seal::<SALT>(packet, &mut sealed, |salt| self.key(salt));
        send(&sealed)
    }

    fn open(&self, _from: SocketAddr, buf: &mut [u8], length: usize) -> Option<usize> {
        xor_open::<SALT>(buf, length, |salt| self.key(salt))
    }

    fn overhead(&self) -> Option<usize> {
        Some(SALT)
    }

    fn seal_into(&self, packet: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        xor_seal::<SALT>(packet, out, |salt| self.key(salt));
        Ok(())
    }
}

/// Hysteria's XPlus: a random salt, then the packet XORed with SHA-256 of the password and
/// the salt.
pub struct XPlus {
    password: Vec<u8>,
}

const XPLUS_SALT: usize = 16;

impl XPlus {
    pub fn new(password: &str) -> XPlus {
        XPlus {
            password: password.as_bytes().to_vec(),
        }
    }

    fn key(&self, salt: &[u8]) -> [u8; 32] {
        let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut hasher, &self.password);
        sha2::Digest::update(&mut hasher, salt);
        sha2::Digest::finalize(hasher).into()
    }
}

impl Obfs for XPlus {
    fn seal(&self, packet: &[u8], send: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        let mut sealed = Vec::with_capacity(XPLUS_SALT + packet.len());
        xor_seal::<XPLUS_SALT>(packet, &mut sealed, |salt| self.key(salt));
        send(&sealed)
    }

    fn open(&self, _from: SocketAddr, buf: &mut [u8], length: usize) -> Option<usize> {
        xor_open::<XPLUS_SALT>(buf, length, |salt| self.key(salt))
    }

    fn overhead(&self) -> Option<usize> {
        Some(XPLUS_SALT)
    }

    fn seal_into(&self, packet: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        xor_seal::<XPLUS_SALT>(packet, out, |salt| self.key(salt));
        Ok(())
    }
}

const GECKO_FRAGMENT: u8 = 0x80;
const GECKO_HEADER: usize = 5;
const GECKO_MIN_CHUNKS: u8 = 2;
const GECKO_MAX_CHUNKS: u8 = 8;
const GECKO_MAX_ON_WIRE: usize = 2048;
const GECKO_TTL: Duration = Duration::from_secs(8);
const GECKO_MAX_MESSAGES: usize = 4096;
const GECKO_MAX_PER_SOURCE: usize = 8;

/// Hysteria2's Gecko (`hysteria2/gecko.go` in sing-quic): Salamander, with each long-header
/// packet (the handshake, whose sizes give QUIC away) cut into 2 to 8 chunks, each padded to a
/// random size within the range and sent as a datagram of its own. Short-header packets go as
/// Salamander alone.
pub struct Gecko {
    salamander: Salamander,
    min: usize,
    max: usize,
    message: AtomicU8,
    pending: Mutex<Pending>,
}

/// Messages whose chunks have not all arrived.
struct Pending {
    messages: HashMap<(SocketAddr, u8), Message>,
    per_source: HashMap<SocketAddr, usize>,
    swept: Instant,
}

struct Message {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    deadline: Instant,
}

impl Gecko {
    /// The default range, 512 to 1200 bytes, for a size of 0.
    pub fn new(
        password: &str,
        min_packet_size: i64,
        max_packet_size: i64,
    ) -> Result<Gecko, String> {
        let min = if min_packet_size == 0 {
            512
        } else {
            min_packet_size
        };
        let max = if max_packet_size == 0 {
            1200
        } else {
            max_packet_size
        };
        if min <= 0 || min > max || max > GECKO_MAX_ON_WIRE as i64 {
            return Err("gecko: invalid packet size range".to_string());
        }
        Ok(Gecko {
            salamander: Salamander::new(password),
            min: min as usize,
            max: max as usize,
            message: AtomicU8::new(0),
            pending: Mutex::new(Pending {
                messages: HashMap::new(),
                per_source: HashMap::new(),
                swept: Instant::now(),
            }),
        })
    }

    /// Padding that brings a chunk's datagram to a random size within the range, if it fits.
    fn padding(&self, chunk: usize) -> usize {
        let base = SALT + GECKO_HEADER + chunk;
        let low = self.min.max(base);
        if low > self.max {
            return 0;
        }
        low - base + random_below(self.max - low + 1)
    }

    fn accept(
        &self,
        from: SocketAddr,
        id: u8,
        index: u8,
        total: u8,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let mut pending = lock(&self.pending);
        let now = Instant::now();
        if now.saturating_duration_since(pending.swept) >= GECKO_TTL / 2 {
            pending.sweep(now);
        }
        let key = (from, id);
        if !pending.messages.contains_key(&key) {
            if pending.per_source.get(&from).copied().unwrap_or(0) >= GECKO_MAX_PER_SOURCE {
                return None;
            }
            if pending.messages.len() >= GECKO_MAX_MESSAGES
                && let Some(oldest) = pending
                    .messages
                    .iter()
                    .min_by_key(|(_, message)| message.deadline)
                    .map(|(key, _)| *key)
            {
                pending.drop_message(oldest);
            }
            pending.messages.insert(
                key,
                Message {
                    chunks: vec![None; usize::from(total)],
                    received: 0,
                    deadline: now + GECKO_TTL,
                },
            );
            *pending.per_source.entry(from).or_default() += 1;
        }
        let message = pending.messages.get_mut(&key)?;
        if message.chunks.len() != usize::from(total) {
            return None;
        }
        let slot = message.chunks.get_mut(usize::from(index))?;
        if slot.is_some() {
            return None;
        }
        *slot = Some(payload.to_vec());
        message.received += 1;
        if message.received < message.chunks.len() {
            return None;
        }
        let packet = message.chunks.iter().flatten().flatten().copied().collect();
        pending.drop_message(key);
        Some(packet)
    }
}

impl Pending {
    fn drop_message(&mut self, key: (SocketAddr, u8)) {
        if self.messages.remove(&key).is_none() {
            return;
        }
        if let Some(count) = self.per_source.get_mut(&key.0) {
            *count -= 1;
            if *count == 0 {
                self.per_source.remove(&key.0);
            }
        }
    }

    fn sweep(&mut self, now: Instant) {
        let expired: Vec<_> = self
            .messages
            .iter()
            .filter(|(_, message)| now > message.deadline)
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            self.drop_message(key);
        }
        self.swept = now;
    }
}

fn random_below(bound: usize) -> usize {
    (UnwrapErr(SysRng).next_u64() % bound as u64) as usize
}

impl Obfs for Gecko {
    fn seal(&self, packet: &[u8], send: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        if packet.is_empty() {
            return Ok(());
        }
        if packet[0] & GECKO_FRAGMENT == 0 {
            return self.salamander.seal(packet, send);
        }
        let chunks = GECKO_MIN_CHUNKS
            + random_below(usize::from(GECKO_MAX_CHUNKS - GECKO_MIN_CHUNKS + 1)) as u8;
        let size = packet.len() / usize::from(chunks);
        let id = self.message.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let mut frame = Vec::with_capacity(GECKO_MAX_ON_WIRE);
        for index in 0..chunks {
            let start = usize::from(index) * size;
            let end = if index + 1 < chunks {
                start + size
            } else {
                packet.len()
            };
            let chunk = &packet[start..end];
            let padding = self.padding(chunk.len());
            frame.clear();
            frame.extend_from_slice(&[GECKO_FRAGMENT, id, (index << 4) | chunks]);
            frame.extend_from_slice(&(padding as u16).to_be_bytes());
            frame.resize(GECKO_HEADER + padding, 0);
            UnwrapErr(SysRng).fill_bytes(&mut frame[GECKO_HEADER..]);
            frame.extend_from_slice(chunk);
            self.salamander.seal(&frame, send)?;
        }
        Ok(())
    }

    fn open(&self, from: SocketAddr, buf: &mut [u8], length: usize) -> Option<usize> {
        let length = self.salamander.open(from, buf, length)?;
        if length == 0 || buf[0] & GECKO_FRAGMENT == 0 {
            return (length > 0).then_some(length);
        }
        if length < GECKO_HEADER {
            return None;
        }
        let (id, index, total) = (buf[1], buf[2] >> 4, buf[2] & 0x0f);
        let start = GECKO_HEADER + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
        if !(GECKO_MIN_CHUNKS..=GECKO_MAX_CHUNKS).contains(&total)
            || index >= total
            || start > length
        {
            return None;
        }
        let packet = self.accept(from, id, index, total, &buf[start..length])?;
        let target = buf.get_mut(..packet.len())?;
        target.copy_from_slice(&packet);
        Some(packet.len())
    }
}

fn received(meta: &mut RecvMeta, addr: SocketAddr, len: usize) {
    *meta = RecvMeta {
        addr,
        len,
        stride: len,
        ..RecvMeta::default()
    };
}

/// A UDP socket whose datagrams are obfuscated.
pub struct ObfsSocket {
    io: UdpSocket,
    obfs: Arc<dyn Obfs>,
    /// quinn's own socket state, for GSO and GRO, when every packet is a datagram of its own.
    batch: Option<UdpSocketState>,
}

impl ObfsSocket {
    pub fn new(io: UdpSocket, obfs: Arc<dyn Obfs>) -> io::Result<Arc<ObfsSocket>> {
        // The sizes quic-go asks for, as far as the system allows.
        const BUFFER: usize = 8 << 20;
        let socket = socket2::SockRef::from(&io);
        let _ = socket.set_recv_buffer_size(BUFFER);
        let _ = socket.set_send_buffer_size(BUFFER);
        let batch = match obfs.overhead() {
            Some(_) => Some(UdpSocketState::new((&io).into())?),
            None => None,
        };
        Ok(Arc::new(ObfsSocket { io, obfs, batch }))
    }

    /// Seals every segment of `transmit` into one buffer, each its own datagram, and sends them
    /// with one system call.
    fn send_batch(
        &self,
        batch: &UdpSocketState,
        overhead: usize,
        transmit: &Transmit,
    ) -> io::Result<()> {
        thread_local!(static SEALED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) });
        SEALED.with_borrow_mut(|sealed| {
            sealed.clear();
            let segment = transmit
                .segment_size
                .unwrap_or(transmit.contents.len())
                .max(1);
            for packet in transmit.contents.chunks(segment) {
                self.obfs.seal_into(packet, sealed)?;
            }
            let sealed = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: sealed,
                segment_size: transmit.segment_size.map(|size| size + overhead),
                src_ip: transmit.src_ip,
            };
            self.io.try_io(Interest::WRITABLE, || {
                batch.send((&self.io).into(), &sealed)
            })
        })
    }

    /// Opens each GRO segment of what `batch` received in place and packs the packets back to
    /// back, one stride apart; a segment that does not open is dropped.
    fn open_batch(
        &self,
        overhead: usize,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        count: usize,
    ) -> usize {
        let mut kept = 0;
        for index in 0..count {
            let RecvMeta {
                addr, len, stride, ..
            } = meta[index];
            let stride = stride.max(1);
            let buf = &mut bufs[index][..len];
            let mut packed = 0;
            for start in (0..len).step_by(stride) {
                let end = (start + stride).min(len);
                if let Some(length) = self.obfs.open(addr, &mut buf[start..end], end - start) {
                    buf.copy_within(start..start + length, packed);
                    packed += length;
                }
            }
            if packed == 0 {
                continue;
            }
            meta[index].len = packed;
            meta[index].stride = stride.saturating_sub(overhead).max(1);
            if kept != index {
                meta.swap(kept, index);
                bufs.swap(kept, index);
            }
            kept += 1;
        }
        kept
    }
}

impl fmt::Debug for ObfsSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObfsSocket")
            .field("io", &self.io)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct ObfsPoller(Arc<ObfsSocket>);

impl UdpPoller for ObfsPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for ObfsSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ObfsPoller(self))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if let (Some(batch), Some(overhead)) = (&self.batch, self.obfs.overhead()) {
            return self.send_batch(batch, overhead, transmit);
        }
        self.obfs.seal(transmit.contents, &mut |datagram| {
            self.io
                .try_send_to(datagram, transmit.destination)
                .map(|_| ())
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if let (Some(batch), Some(overhead)) = (&self.batch, self.obfs.overhead()) {
            loop {
                ready!(self.io.poll_recv_ready(cx))?;
                if let Ok(count) = self.io.try_io(Interest::READABLE, || {
                    batch.recv((&self.io).into(), bufs, meta)
                }) {
                    let kept = self.open_batch(overhead, bufs, meta, count);
                    if kept > 0 {
                        return Poll::Ready(Ok(kept));
                    }
                }
            }
        }
        loop {
            let mut read = ReadBuf::new(&mut bufs[0]);
            let addr = ready!(self.io.poll_recv_from(cx, &mut read))?;
            let length = read.filled().len();
            if let Some(length) = self.obfs.open(addr, &mut bufs[0], length) {
                received(&mut meta[0], addr, length);
                break;
            }
        }
        let mut count = 1;
        // What else has arrived goes with it, as far as quinn gave room.
        while count < bufs.len().min(meta.len()) {
            let Ok((length, addr)) = self.io.try_recv_from(&mut bufs[count]) else {
                break;
            };
            if let Some(length) = self.obfs.open(addr, &mut bufs[count], length) {
                received(&mut meta[count], addr, length);
                count += 1;
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.batch
            .as_ref()
            .is_some_and(UdpSocketState::may_fragment)
    }

    fn max_transmit_segments(&self) -> usize {
        self.batch
            .as_ref()
            .map_or(1, UdpSocketState::max_gso_segments)
    }

    fn max_receive_segments(&self) -> usize {
        self.batch.as_ref().map_or(1, UdpSocketState::gro_segments)
    }
}

/// A socket whose server port changes under the connection (Hysteria's port hopping): what
/// quinn sends goes to the port of the moment, and what arrives is the server's whatever port
/// it left from.
pub struct Hop {
    inner: Arc<dyn AsyncUdpSocket>,
    remote: SocketAddr,
    ports: Vec<u16>,
    port: AtomicU16,
}

impl Hop {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, remote: SocketAddr, ports: Vec<u16>) -> Arc<Hop> {
        let hop = Arc::new(Hop {
            inner,
            remote,
            ports,
            port: AtomicU16::new(remote.port()),
        });
        hop.hop();
        hop
    }

    /// Moves to another of the ports.
    pub fn hop(&self) {
        if !self.ports.is_empty() {
            let port = self.ports[UnwrapErr(SysRng).next_u32() as usize % self.ports.len()];
            self.port.store(port, Ordering::Relaxed);
        }
    }
}

impl fmt::Debug for Hop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hop")
            .field("remote", &self.remote)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Hop {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut destination = transmit.destination;
        destination.set_port(self.port.load(Ordering::Relaxed));
        self.inner.try_send(&Transmit {
            destination,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for meta in &mut meta[..count] {
            if meta.addr.ip() == self.remote.ip() {
                meta.addr = self.remote;
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FROM: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 4433);

    fn sealed(obfs: &dyn Obfs, packet: &[u8]) -> Vec<Vec<u8>> {
        let mut datagrams = Vec::new();
        obfs.seal(packet, &mut |datagram| {
            datagrams.push(datagram.to_vec());
            Ok(())
        })
        .unwrap();
        datagrams
    }

    fn opened(obfs: &dyn Obfs, datagram: &[u8]) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 4096];
        buf[..datagram.len()].copy_from_slice(datagram);
        obfs.open(FROM, &mut buf, datagram.len())
            .map(|length| buf[..length].to_vec())
    }

    /// Computed apart from this code, with Python's `hashlib`: BLAKE2b-256 for Salamander and
    /// SHA-256 for XPlus of `secret` and the salt 1, 2, 3…
    #[test]
    fn datagrams_open_with_the_keys_of_the_protocols() {
        let unhex = |text: &str| -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect()
        };
        let packet = unhex(
            "40070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11",
        );
        let salamander = unhex(
            "010203040506070842055dd39be77850b388d87d9b79b1f4b68f8c7cc2b144819e77592c0af9cedde2e5bd337bc75870",
        );
        assert_eq!(
            opened(&Salamander::new("secret"), &salamander).as_ref(),
            Some(&packet)
        );
        let xplus = unhex(
            "0102030405060708090a0b0c0d0e0f1018c91e7aaa321225e00c59c09f4cd319ae3e9a6dc8f2ff0ab99f8eb8f23b2b14b829fe9a4a123205",
        );
        assert_eq!(
            opened(&XPlus::new("secret"), &xplus).as_ref(),
            Some(&packet)
        );
    }

    #[test]
    fn salamander_xors_each_byte_with_the_key_at_its_offset() {
        let obfs = Salamander::new("secret");
        for length in [0, 1, 15, 16, 17, 31, 32, 33, 47, 100, 1200, 1201] {
            let packet: Vec<u8> = (0..length).map(|i| (i * 7) as u8).collect();
            let datagram = sealed(&obfs, &packet).remove(0);
            let key = obfs.key(&datagram[..SALT]);
            let expected: Vec<u8> = packet
                .iter()
                .enumerate()
                .map(|(i, byte)| byte ^ key[i % 32])
                .collect();
            assert_eq!(&datagram[SALT..], &expected[..], "length {length}");
            if length > 0 {
                assert_eq!(opened(&obfs, &datagram), Some(packet), "length {length}");
            }
        }
    }

    #[test]
    fn salamander_opens_what_it_sealed_and_drops_what_is_too_short() {
        let obfs = Salamander::new("secret");
        let datagrams = sealed(&obfs, b"a quic packet");
        assert_eq!(datagrams.len(), 1);
        assert_eq!(datagrams[0].len(), SALT + 13);
        assert_ne!(&datagrams[0][SALT..], b"a quic packet");
        assert_eq!(
            opened(&obfs, &datagrams[0]).as_deref(),
            Some(&b"a quic packet"[..])
        );
        assert!(opened(&obfs, &[0u8; SALT]).is_none());
    }

    #[test]
    fn xplus_opens_what_it_sealed() {
        let obfs = XPlus::new("secret");
        let datagrams = sealed(&obfs, b"a quic packet");
        assert_eq!(datagrams[0].len(), XPLUS_SALT + 13);
        let key = obfs.key(&datagrams[0][..XPLUS_SALT]);
        assert_eq!(datagrams[0][XPLUS_SALT] ^ key[0], b'a');
        assert_eq!(
            opened(&obfs, &datagrams[0]).as_deref(),
            Some(&b"a quic packet"[..])
        );
        assert!(opened(&obfs, &[0u8; XPLUS_SALT]).is_none());
    }

    #[test]
    fn gecko_sends_a_short_header_packet_as_salamander() {
        let gecko = Gecko::new("secret", 0, 0).unwrap();
        let packet = [0x40, 1, 2, 3];
        let datagrams = sealed(&gecko, &packet);
        assert_eq!(datagrams.len(), 1);
        assert_eq!(
            opened(&Salamander::new("secret"), &datagrams[0]).as_deref(),
            Some(&packet[..])
        );
        assert_eq!(opened(&gecko, &datagrams[0]).as_deref(), Some(&packet[..]));
    }

    #[test]
    fn gecko_cuts_a_long_header_packet_into_padded_chunks_and_joins_them_in_any_order() {
        let (min, max) = (600, 900);
        let gecko = Gecko::new("secret", min, max).unwrap();
        let salamander = Salamander::new("secret");
        let packet: Vec<u8> = std::iter::once(0xc0)
            .chain((1..1200u32).map(|i| (i * 13) as u8))
            .collect();
        for round in 0..20 {
            let mut datagrams = sealed(&gecko, &packet);
            let total = datagrams.len();
            assert!((2..=8).contains(&total), "round {round}: {total} chunks");
            let mut carried = 0;
            for (index, datagram) in datagrams.iter().enumerate() {
                let frame = opened(&salamander, datagram).unwrap();
                assert_eq!(
                    (frame[0], frame[2]),
                    (GECKO_FRAGMENT, ((index as u8) << 4) | total as u8),
                    "round {round}, chunk {index}"
                );
                let padding = usize::from(u16::from_be_bytes([frame[3], frame[4]]));
                carried += frame.len() - GECKO_HEADER - padding;
                let size = datagram.len() as i64;
                assert!(
                    size > max || (min..=max).contains(&size),
                    "round {round}, chunk {index}: {size} bytes on the wire"
                );
            }
            assert_eq!(carried, packet.len(), "round {round}");
            datagrams.reverse();
            let last = datagrams.pop().unwrap();
            for datagram in &datagrams {
                assert!(
                    opened(&gecko, datagram).is_none(),
                    "round {round}: a packet before its last chunk"
                );
            }
            assert!(
                opened(&gecko, &last) == Some(packet.clone()),
                "round {round}: the joined packet differs"
            );
        }
        assert!(lock(&gecko.pending).messages.is_empty());
    }

    #[test]
    fn gecko_refuses_a_range_it_cannot_send() {
        for (min, max) in [(-1, 1200), (1300, 1200), (512, 2049)] {
            assert!(Gecko::new("secret", min, max).is_err(), "{min}..{max}");
        }
        assert!(Gecko::new("secret", 2048, 2048).is_ok());
    }

    #[test]
    fn gecko_holds_few_unfinished_messages_per_source() {
        let gecko = Gecko::new("secret", 0, 0).unwrap();
        let packet = vec![0xc0; 1200];
        for _ in 0..GECKO_MAX_PER_SOURCE * 2 {
            let datagrams = sealed(&gecko, &packet);
            assert!(opened(&gecko, &datagrams[0]).is_none());
        }
        assert_eq!(lock(&gecko.pending).messages.len(), GECKO_MAX_PER_SOURCE);
    }

    /// Lost chunks leave messages that never finish: until they expire their source gets no
    /// other through, and then it does.
    #[test]
    fn gecko_forgets_unfinished_messages_once_they_expire() {
        let gecko = Gecko::new("secret", 0, 0).unwrap();
        let packet = vec![0xc0; 1200];
        for _ in 0..GECKO_MAX_PER_SOURCE {
            opened(&gecko, &sealed(&gecko, &packet)[0]);
        }
        let whole = || {
            let datagrams = sealed(&gecko, &packet);
            datagrams
                .iter()
                .find_map(|datagram| opened(&gecko, datagram))
        };
        assert_eq!(whole(), None, "the source has as many as it may");
        {
            let mut pending = lock(&gecko.pending);
            let past = Instant::now() - GECKO_TTL;
            pending.swept = past;
            for message in pending.messages.values_mut() {
                message.deadline = past;
            }
        }
        assert_eq!(whole().as_ref(), Some(&packet));
        let pending = lock(&gecko.pending);
        assert!(pending.messages.is_empty() && pending.per_source.is_empty());
    }
}
