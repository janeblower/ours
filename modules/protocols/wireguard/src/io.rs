//! The data path of one shard: its TUN queue and its UDP socket, both read in batches. What the
//! kernel hands over through the queue is split, sealed in place and sent with UDP GSO; what the
//! socket receives with UDP GRO is opened in place and written back to the queue joined into
//! TCP super-packets.

use ours_api::lock;
use ours_atomic64::AtomicU64;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ours_net_sys::udp;
#[cfg(feature = "ciphers")]
use ours_wireguard::ciphers::Cipher;
use ours_wireguard::crypto::TAG_LEN;
use ours_wireguard::device::{Action, Device, Peer};
use ours_wireguard::ext::{Kind, TRANSPORT_HEADER_LEN, TRANSPORT_MIN_LEN, Wire, classify_plain};
use ours_wireguard::offload::{self, Coalescer, MAX_PACKET, VNET_HDR_LEN, VnetHdr};
use ours_wireguard::session::{self, Keypair};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tracing::debug;

use crate::nat::Nat;
use crate::resolve::Name;

/// The most segments one TUN read may stand for: a 64 KiB super-packet of the smallest MSS.
const OUT_LEN: usize = 512 * 1024;
/// UDP GSO sends at most this many segments at once.
const MAX_SEGMENTS: usize = 64;
const MAX_UDP_PAYLOAD: usize = 65_000;
/// Handshake messages a second above which a responder asks for cookies.
const UNDER_LOAD: u64 = 64;

/// What the shards of one endpoint share.
pub struct Shared {
    pub tag: Arc<str>,
    pub device: Arc<Device>,
    pub nat: Arc<Nat>,
    /// The socket of the first shard, which the timers send from.
    pub first: std::sync::Mutex<Option<(Arc<UdpSocket>, bool)>>,
    /// The domains of the peers given by one, by peer.
    pub names: Vec<Option<Arc<Name>>>,
    /// The device's MTU: a packet is padded to at most this, as the reference implementations do.
    pub mtu: usize,
    handshakes: AtomicU64,
    under_load: AtomicBool,
}

impl Shared {
    pub fn new(
        tag: Arc<str>,
        device: Arc<Device>,
        nat: Arc<Nat>,
        names: Vec<Option<Arc<Name>>>,
        mtu: usize,
    ) -> Shared {
        Shared {
            tag,
            device,
            nat,
            first: std::sync::Mutex::new(None),
            names,
            mtu,
            handshakes: AtomicU64::new(0),
            under_load: AtomicBool::new(false),
        }
    }

    /// Looks peer `id`'s domain up again as a handshake with it starts.
    fn refresh(&self, id: usize) {
        if let Some(Some(name)) = self.names.get(id) {
            let device = Arc::clone(&self.device);
            name.refresh(&self.tag, move |next| device.peers[id].set_endpoint(next));
        }
    }
}

/// A dual-stack socket reaches IPv4 peers at their mapped address.
fn mapped(address: SocketAddr, v6: bool) -> SocketAddr {
    match address {
        SocketAddr::V4(v4) if v6 => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        other => other,
    }
}

fn unmapped(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => address,
        },
        other => other,
    }
}

fn send_now(socket: &UdpSocket, v6: bool, datagram: &[u8], to: SocketAddr) {
    if let Err(error) = socket.try_send_to(datagram, mapped(to, v6)) {
        debug!("wireguard: send to {to}: {error}");
    }
}

/// Sends `data`, datagrams of `stride` bytes but the last, with as few `sendmsg` as UDP GSO allows.
async fn send_segments(socket: &UdpSocket, data: &[u8], stride: usize, to: SocketAddr) {
    let per_send = (MAX_UDP_PAYLOAD / stride).clamp(1, MAX_SEGMENTS) * stride;
    for chunk in data.chunks(per_send) {
        let segment = (chunk.len() > stride).then_some(stride as u16);
        let result = socket
            .async_io(Interest::WRITABLE, || {
                udp::send_segments(socket, &[IoSlice::new(chunk)], segment, to)
            })
            .await;
        if let Err(error) = result {
            debug!("wireguard: send to {to}: {error}");
            return;
        }
    }
}

/// Sends datagrams that lie `stride` bytes apart in `out` and are `sizes` long: each run of equal
/// sizes, and a shorter one ending it, goes with one UDP GSO `sendmsg` gathered where they lie.
async fn send_runs(socket: &UdpSocket, out: &[u8], stride: usize, sizes: &[usize], to: SocketAddr) {
    let mut start = 0;
    while start < sizes.len() {
        let segment = sizes[start];
        let end = run_end(sizes, start);
        let mut slices = [IoSlice::new(&[]); MAX_SEGMENTS];
        for (slice, index) in slices.iter_mut().zip(start..end) {
            *slice = IoSlice::new(&out[index * stride..index * stride + sizes[index]]);
        }
        let slices = &slices[..end - start];
        let gso = (slices.len() > 1).then_some(segment as u16);
        let result = socket
            .async_io(Interest::WRITABLE, || {
                udp::send_segments(socket, slices, gso, to)
            })
            .await;
        if let Err(error) = result {
            debug!("wireguard: send to {to}: {error}");
            return;
        }
        start = end;
    }
}

/// Where the run of datagrams starting at `start` ends: GSO takes equal sizes and a shorter last.
fn run_end(sizes: &[usize], start: usize) -> usize {
    let segment = sizes[start];
    let mut end = start + 1;
    let mut total = segment;
    while end < sizes.len()
        && end - start < MAX_SEGMENTS
        && sizes[end] <= segment
        && total + sizes[end] <= MAX_UDP_PAYLOAD
    {
        total += sizes[end];
        end += 1;
        if sizes[end - 1] < segment {
            break;
        }
    }
    end
}

/// Seals each packet for `peer` and sends it; what a handshake let go.
fn send_packets(
    shared: &Shared,
    peer: &Peer,
    socket: &UdpSocket,
    v6: bool,
    packets: impl IntoIterator<Item = Vec<u8>>,
    keepalive: bool,
) {
    let device = &shared.device;
    let (Some(keypair), Some(endpoint)) = (device.sending(peer), peer.endpoint()) else {
        return;
    };
    let mut message = Vec::new();
    let mut any = false;
    for packet in packets {
        any = true;
        seal_one(shared, peer, &keypair, &mut message, &packet);
        send_now(socket, v6, &message, endpoint);
    }
    if !any && keepalive {
        seal_one(shared, peer, &keypair, &mut message, &[]);
        send_now(socket, v6, &message, endpoint);
    }
    device.sent(peer, any, Instant::now());
}

fn seal_one(shared: &Shared, peer: &Peer, keypair: &Keypair, message: &mut Vec<u8>, packet: &[u8]) {
    let wire = shared.device.wire().as_ref();
    let prefix = wire.prefix_len(Kind::Transport);
    let padded = padded_len(wire, peer, prefix, packet.len(), usize::MAX, shared.mtu);
    message.clear();
    message.resize(prefix + TRANSPORT_HEADER_LEN + padded + TAG_LEN, 0);
    message[prefix + TRANSPORT_HEADER_LEN..prefix + TRANSPORT_HEADER_LEN + packet.len()]
        .copy_from_slice(packet);
    let Some(counter) = keypair.reserve(1) else {
        return;
    };
    let len = keypair.seal_padded(wire, counter, &mut message[prefix..], packet.len(), padded);
    message.truncate(prefix + len);
    peer.mark(&mut message[prefix..]);
    if !wire.plain() {
        wire.finish_transport(message);
    }
    peer.count_sent(message.len());
}

/// The length a packet of `len` bytes is padded to in a transport message; at most `room`.
#[inline]
fn padded_len(
    wire: &dyn Wire,
    peer: &Peer,
    prefix: usize,
    len: usize,
    room: usize,
    mtu: usize,
) -> usize {
    if wire.varies() {
        peer.widen((prefix + TRANSPORT_MIN_LEN + len) as u32);
    }
    match wire.transport_padding(len, peer.window()) {
        Some(extra) => len + extra.min(room.saturating_sub(len)),
        None => plain_padded(len, mtu),
    }
}

/// WireGuard's padding: to a multiple of 16, but not past the MTU, so that a full-sized packet
/// still fits the path the MTU was chosen for.
fn plain_padded(len: usize, mtu: usize) -> usize {
    len.next_multiple_of(session::PADDING).min(mtu.max(len))
}

/// Reads the TUN queue: every packet goes, sealed, to the peer whose allowed IPs hold its
/// destination.
pub async fn from_tun(
    shared: Arc<Shared>,
    tun: Arc<AsyncFd<OwnedFd>>,
    socket: Arc<UdpSocket>,
    v6: bool,
) {
    let mut read = vec![0u8; VNET_HDR_LEN + MAX_PACKET];
    let mut out = vec![0u8; OUT_LEN];
    let mut lens = Vec::with_capacity(MAX_SEGMENTS);
    let device = &shared.device;
    loop {
        let len = match read_tun(&tun, &mut read).await {
            Ok(len) => len,
            Err(error) => {
                debug!("wireguard[{}]: read from the device: {error}", shared.tag);
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let Some(hdr) = VnetHdr::decode(&read[..len]) else {
            continue;
        };
        let packet = &mut read[VNET_HDR_LEN..len];
        let Some(destination) = offload::destination(packet) else {
            continue;
        };
        let Some(&id) = device.routes.lookup(destination) else {
            continue;
        };
        let peer = &device.peers[id];
        let Some(first) = offload::segment_len(&hdr, packet) else {
            continue;
        };
        let wire = device.wire().as_ref();
        let plain = wire.plain();
        let prefix = if plain {
            0
        } else {
            wire.prefix_len(Kind::Transport)
        };
        let headroom = prefix + TRANSPORT_HEADER_LEN;
        // UDP GSO cuts the batch every `stride` bytes: exactly what a full segment is sealed to.
        let mut stride = headroom + plain_padded(first, shared.mtu) + TAG_LEN;
        let mut split = false;
        if !plain && wire.varies() {
            // Padded datagrams stay within the window, which the first segment widens to itself.
            peer.widen((prefix + TRANSPORT_MIN_LEN + first) as u32);
            let wide = stride.max(peer.window() as usize);
            if wide > stride {
                split = offload::split(&hdr, packet, &mut out, wide, headroom, &mut lens).is_ok();
                if split {
                    stride = wide;
                }
            }
        }
        if !split && offload::split(&hdr, packet, &mut out, stride, headroom, &mut lens).is_err() {
            continue;
        }
        let now = Instant::now();
        for (index, len) in lens.iter().enumerate() {
            let at = index * stride + headroom;
            shared.nat.outbound(&mut out[at..at + len], now);
        }
        let keypair = device.sending(peer);
        let (Some(keypair), Some(endpoint)) = (keypair, peer.endpoint()) else {
            for (index, len) in lens.iter().enumerate() {
                let at = index * stride + headroom;
                peer.stage(out[at..at + len].to_vec());
            }
            initiate(&shared, peer, &socket, v6, now);
            continue;
        };
        let Some(counter) = keypair.reserve(lens.len() as u64) else {
            initiate(&shared, peer, &socket, v6, now);
            continue;
        };
        if plain {
            let mut total = 0;
            for (index, len) in lens.iter().enumerate() {
                let at = index * stride;
                let sealed = keypair.seal_padded(
                    wire,
                    counter + index as u64,
                    &mut out[at..at + stride],
                    *len,
                    plain_padded(*len, shared.mtu),
                );
                peer.mark(&mut out[at..at + sealed]);
                peer.count_sent(sealed);
                total = at + sealed;
            }
            send_segments(&socket, &out[..total], stride, mapped(endpoint, v6)).await;
        } else {
            seal_obfuscated(
                wire,
                shared.mtu,
                peer,
                &keypair,
                counter,
                &mut out,
                stride,
                prefix,
                &mut lens,
                &socket,
                mapped(endpoint, v6),
            )
            .await;
        }
        device.sent(peer, true, now);
    }
}

/// Seals the segments of a batch in AmneziaWG's shape and sends them with UDP GSO: all at once
/// while they are of one length, else in runs of equal lengths. `lens` becomes the datagrams'.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a distinct piece of per-call state; a bundling struct would only restate them"
)]
async fn seal_obfuscated(
    wire: &dyn Wire,
    mtu: usize,
    peer: &Peer,
    keypair: &Keypair,
    counter: u64,
    out: &mut [u8],
    stride: usize,
    prefix: usize,
    lens: &mut [usize],
    socket: &UdpSocket,
    to: SocketAddr,
) {
    let varies = wire.varies();
    let room = stride - prefix - TRANSPORT_HEADER_LEN - TAG_LEN;
    let mut total = 0;
    for (index, len) in lens.iter_mut().enumerate() {
        let at = index * stride;
        let padded = padded_len(wire, peer, prefix, *len, room, mtu);
        let sealed = keypair.seal_padded(
            wire,
            counter + index as u64,
            &mut out[at + prefix..at + stride],
            *len,
            padded,
        );
        peer.mark(&mut out[at + prefix..at + prefix + sealed]);
        *len = prefix + sealed;
        peer.count_sent(*len);
        total = at + prefix + sealed;
    }
    wire.finish_transports(out, stride, lens);
    if varies {
        send_runs(socket, out, stride, lens, to).await;
    } else {
        send_segments(socket, &out[..total], stride, to).await;
    }
}

fn initiate(shared: &Shared, peer: &Peer, socket: &UdpSocket, v6: bool, now: Instant) {
    let Some(endpoint) = peer.endpoint() else {
        shared.refresh(peer.id);
        return;
    };
    if let Some(datagrams) = shared.device.initiate(peer, now, false) {
        shared.refresh(peer.id);
        for datagram in datagrams {
            send_now(socket, v6, &datagram, endpoint);
        }
    }
}

async fn read_tun(tun: &AsyncFd<OwnedFd>, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut guard = tun.readable().await?;
        match guard
            .try_io(|fd| rustix::io::read(fd.get_ref(), &mut *buffer).map_err(io::Error::from))
        {
            Ok(result) => return result,
            Err(_would_block) => continue,
        }
    }
}

/// A batch the socket received: its length, source and the GRO segment size (zero for one).
fn receive(
    socket: &UdpSocket,
    buffer: &mut [u8],
    control: &mut udp::SegmentsControl,
) -> io::Result<(usize, SocketAddr, usize)> {
    let (len, source, segment) = udp::receive_segments(socket, buffer, control)?;
    Ok((len, unmapped(source), segment))
}

/// Reads the UDP socket: handshakes are answered, transport messages opened and written to the
/// TUN queue.
/// What opening batches keeps from one to the next.
#[derive(Default)]
struct Opener {
    cached: Option<(u32, Arc<Peer>, Arc<Keypair>)>,
    /// The last inner source and the peer its allowed IPs name: a batch is mostly one flow.
    routed: Option<(IpAddr, Option<usize>)>,
    /// What an obfuscated wire found each datagram of the batch to be.
    classified: Vec<Option<(Kind, usize)>>,
}

impl Opener {
    /// Handles the datagrams of a batch: answers handshakes, opens transport messages in place
    /// and joins what goes to the device in `coalescer`, ready to be written.
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is a distinct piece of per-call state; a bundling struct would only restate them"
    )]
    fn open(
        &mut self,
        shared: &Shared,
        socket: &UdpSocket,
        v6: bool,
        buffer: &mut [u8],
        len: usize,
        source: SocketAddr,
        segment: usize,
        coalescer: &mut Coalescer,
    ) {
        let device = &shared.device;
        let now = Instant::now();
        let mut received: Option<(Arc<Peer>, Arc<Keypair>, bool)> = None;
        coalescer.clear();
        let step = if segment == 0 { len } else { segment };
        let wire = device.wire();
        if !wire.plain() {
            wire.classify_batch(&mut buffer[..len], step, &mut self.classified);
        }
        let mut at = 0;
        while at < len {
            let end = (at + step).min(len);
            let datagram = &mut buffer[at..end];
            let classified = if wire.plain() {
                classify_plain(datagram)
            } else {
                self.classified[at / step]
            };
            match classified {
                Some((Kind::Transport, offset)) => {
                    let message = &mut datagram[offset..];
                    let Some(index) = session::receiver(message) else {
                        at = end;
                        continue;
                    };
                    if self
                        .cached
                        .as_ref()
                        .is_none_or(|(known, _, _)| *known != index)
                    {
                        self.cached = device
                            .transport(index)
                            .map(|(peer, keypair)| (index, peer, keypair));
                    }
                    let Some((_, peer, keypair)) = self.cached.as_ref() else {
                        at = end;
                        continue;
                    };
                    let opened = keypair
                        .open(message)
                        .filter(|(counter, _)| keypair.accept(*counter));
                    if let Some((_, plain)) = opened {
                        peer.count_received(end - at);
                        let start = at + offset + TRANSPORT_HEADER_LEN;
                        // AmneziaWG pads keepalives with zeros, which no IP packet starts with.
                        let data = plain > 0 && buffer[start] != 0;
                        if wire.varies() {
                            peer.widen((offset + TRANSPORT_HEADER_LEN + plain) as u32);
                        }
                        match &mut received {
                            Some((_, known, any)) if Arc::ptr_eq(known, keypair) => *any |= data,
                            _ => {
                                if let Some(done) =
                                    received.replace((Arc::clone(peer), Arc::clone(keypair), data))
                                {
                                    record(shared, socket, v6, done, source, now);
                                }
                            }
                        }
                        let packet = &mut buffer[start..start + plain];
                        let allowed = match offload::source(packet) {
                            Some(inner) => {
                                if self.routed.is_none_or(|(known, _)| known != inner) {
                                    self.routed =
                                        Some((inner, device.routes.lookup(inner).copied()));
                                }
                                self.routed.is_some_and(|(_, id)| id == Some(peer.id))
                            }
                            None => false,
                        };
                        if data
                            && allowed
                            && let Some(len) = offload::ip_len(packet)
                            && shared.nat.inbound(&mut packet[..len], now)
                        {
                            coalescer.push(buffer, start, len);
                        }
                    }
                }
                Some((kind, offset)) => {
                    let count = shared.handshakes.fetch_add(1, Ordering::Relaxed) + 1;
                    if count > UNDER_LOAD {
                        shared.under_load.store(true, Ordering::Relaxed);
                    }
                    let handled = device.handshake(
                        datagram,
                        kind,
                        offset,
                        source,
                        shared.under_load.load(Ordering::Relaxed),
                    );
                    if let Some(reply) = handled.reply {
                        send_now(socket, v6, &reply, source);
                    }
                    #[cfg(feature = "ciphers")]
                    if let Some((id, algorithm)) = handled.derived {
                        debug!(
                            "wireguard[{}]: peer {id}: session with {}",
                            shared.tag,
                            Cipher::of(algorithm).map_or("?", Cipher::name)
                        );
                    }
                    if let Some(id) = handled.established {
                        let peer = &device.peers[id];
                        send_packets(shared, peer, socket, v6, peer.take_staged(), true);
                    }
                }
                None => {}
            }
            at = end;
        }
        if let Some(done) = received.take() {
            record(shared, socket, v6, done, source, now);
        }
        coalescer.finish(buffer);
    }
}

async fn receive_batch(
    shared: &Shared,
    socket: &UdpSocket,
    buffer: &mut [u8],
    control: &mut udp::SegmentsControl,
) -> (usize, SocketAddr, usize) {
    loop {
        match socket
            .async_io(Interest::READABLE, || receive(socket, buffer, control))
            .await
        {
            Ok(received) => return received,
            Err(error) => debug!("wireguard[{}]: receive: {error}", shared.tag),
        }
    }
}

/// Reads the UDP socket of a shard that opens what it receives itself.
pub async fn from_udp(
    shared: Arc<Shared>,
    socket: Arc<UdpSocket>,
    tun: Arc<AsyncFd<OwnedFd>>,
    v6: bool,
) {
    let mut buffer = vec![0u8; MAX_PACKET + 1];
    let mut control = udp::segments_control();
    let mut coalescer = Coalescer::default();
    let mut opener = Opener::default();
    loop {
        let (len, source, segment) =
            receive_batch(&shared, &socket, &mut buffer, &mut control).await;
        opener.open(
            &shared,
            &socket,
            v6,
            &mut buffer,
            len,
            source,
            segment,
            &mut coalescer,
        );
        write_tun(&tun, &buffer, &coalescer);
    }
}

/// A batch the socket received, waiting to be opened.
struct Batch {
    seq: u64,
    buffer: Vec<u8>,
    len: usize,
    source: SocketAddr,
    segment: usize,
}

#[derive(Default)]
struct Stages {
    queue: VecDeque<Batch>,
    next_seq: u64,
    next_write: u64,
    /// Opened batches that wait for the ones before them.
    ready: BTreeMap<u64, (Vec<u8>, Coalescer)>,
    free: Vec<Vec<u8>>,
    coalescers: Vec<Coalescer>,
    allocated: usize,
}

/// Spreads opening what one peer sends over every shard: one peer's datagrams all reach one
/// socket, and opening them is most of the receive path's work. Batches are written to the
/// device in the order they arrived, so no flow is reordered.
pub struct Pipeline {
    stages: std::sync::Mutex<Stages>,
    work: Notify,
    space: Notify,
    /// Batches in flight at most: the memory the pipeline may hold.
    limit: usize,
}

impl Pipeline {
    pub fn new(shards: usize) -> Pipeline {
        Pipeline {
            stages: std::sync::Mutex::default(),
            work: Notify::new(),
            space: Notify::new(),
            limit: 2 * shards + 2,
        }
    }

    fn stages(&self) -> std::sync::MutexGuard<'_, Stages> {
        lock(&self.stages)
    }

    async fn buffer(&self) -> Vec<u8> {
        loop {
            {
                let mut stages = self.stages();
                if let Some(buffer) = stages.free.pop() {
                    return buffer;
                }
                if stages.allocated < self.limit {
                    stages.allocated += 1;
                    return vec![0u8; MAX_PACKET + 1];
                }
            }
            self.space.notified().await;
        }
    }

    fn push(&self, buffer: Vec<u8>, len: usize, source: SocketAddr, segment: usize) {
        let mut stages = self.stages();
        let seq = stages.next_seq;
        stages.next_seq += 1;
        stages.queue.push_back(Batch {
            seq,
            buffer,
            len,
            source,
            segment,
        });
        drop(stages);
        self.work.notify_one();
    }

    async fn pop(&self) -> (Batch, Coalescer) {
        loop {
            {
                let mut stages = self.stages();
                if let Some(batch) = stages.queue.pop_front() {
                    let coalescer = stages.coalescers.pop().unwrap_or_default();
                    if !stages.queue.is_empty() {
                        self.work.notify_one();
                    }
                    return (batch, coalescer);
                }
            }
            self.work.notified().await;
        }
    }

    /// Hands an opened batch back; writes it and every opened one after it once all before it
    /// are written.
    fn complete(
        &self,
        seq: u64,
        buffer: Vec<u8>,
        coalescer: Coalescer,
        mut write: impl FnMut(&[u8], &Coalescer),
    ) {
        let mut stages = self.stages();
        stages.ready.insert(seq, (buffer, coalescer));
        loop {
            let next = stages.next_write;
            let Some((buffer, coalescer)) = stages.ready.remove(&next) else {
                break;
            };
            write(&buffer, &coalescer);
            stages.free.push(buffer);
            stages.coalescers.push(coalescer);
            stages.next_write += 1;
            self.space.notify_one();
        }
    }
}

/// Reads the UDP socket of a shard for the pipeline.
pub async fn receive_into(shared: Arc<Shared>, pipeline: Arc<Pipeline>, socket: Arc<UdpSocket>) {
    let mut control = udp::segments_control();
    loop {
        let mut buffer = pipeline.buffer().await;
        let (len, source, segment) =
            receive_batch(&shared, &socket, &mut buffer, &mut control).await;
        pipeline.push(buffer, len, source, segment);
    }
}

/// Opens the batches of the pipeline on a shard and writes them to its TUN queue in order.
pub async fn open_from(
    shared: Arc<Shared>,
    pipeline: Arc<Pipeline>,
    socket: Arc<UdpSocket>,
    tun: Arc<AsyncFd<OwnedFd>>,
    v6: bool,
) {
    let mut opener = Opener::default();
    loop {
        let (mut batch, mut coalescer) = pipeline.pop().await;
        opener.open(
            &shared,
            &socket,
            v6,
            &mut batch.buffer,
            batch.len,
            batch.source,
            batch.segment,
            &mut coalescer,
        );
        pipeline.complete(batch.seq, batch.buffer, coalescer, |buffer, coalescer| {
            write_tun(&tun, buffer, coalescer)
        });
    }
}

/// Runs the receive timers and roaming once per session a batch had messages of; a session the
/// peer confirms lets what waited for it go.
fn record(
    shared: &Shared,
    socket: &UdpSocket,
    v6: bool,
    (peer, keypair, data): (Arc<Peer>, Arc<Keypair>, bool),
    source: SocketAddr,
    now: Instant,
) {
    if shared.device.received(&peer, &keypair, source, data, now) {
        send_packets(shared, &peer, socket, v6, peer.take_staged(), false);
    }
}

fn write_tun(tun: &AsyncFd<OwnedFd>, buffer: &[u8], coalescer: &Coalescer) {
    for write in &coalescer.writes {
        let tails = &coalescer.tails[write.tails.0..write.tails.1];
        let mut slices: [IoSlice<'_>; MAX_SEGMENTS + 2] = [IoSlice::new(&[]); MAX_SEGMENTS + 2];
        slices[0] = IoSlice::new(&write.vnet);
        slices[1] = IoSlice::new(&buffer[write.head.0..write.head.0 + write.head.1]);
        let mut count = 2;
        for (start, len) in tails {
            if count == slices.len() {
                break;
            }
            slices[count] = IoSlice::new(&buffer[*start..start + len]);
            count += 1;
        }
        if let Err(error) = rustix::io::writev(tun.get_ref(), &slices[..count]) {
            debug!("wireguard: write to the device: {error}");
        }
    }
}

/// Runs the timers of every peer, from the first shard.
pub async fn timers(shared: Arc<Shared>) {
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut second = Instant::now();
    loop {
        tick.tick().await;
        let now = Instant::now();
        if now.saturating_duration_since(second) >= Duration::from_secs(1) {
            second = now;
            for (id, peer) in shared.device.peers.iter().enumerate() {
                if peer.endpoint().is_none() {
                    shared.refresh(id);
                }
            }
            let count = shared.handshakes.swap(0, Ordering::Relaxed);
            shared
                .under_load
                .store(count > UNDER_LOAD, Ordering::Relaxed);
            shared.nat.expire(now);
        }
        let Some((socket, v6)) = lock(&shared.first).clone() else {
            continue;
        };
        for action in shared.device.tick(now) {
            match action {
                Action::Initiate(id, datagrams) => {
                    shared.refresh(id);
                    if let Some(endpoint) = shared.device.peers[id].endpoint() {
                        for datagram in datagrams {
                            send_now(&socket, v6, &datagram, endpoint);
                        }
                    }
                }
                Action::Keepalive(id) => {
                    let peer = &shared.device.peers[id];
                    send_packets(&shared, peer, &socket, v6, peer.take_staged(), true);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_wireguard::device::PeerConfig;
    use ours_wireguard::ext::{Plain, Vanilla};
    use ours_wireguard::noise::StaticKeys;

    #[test]
    fn padding_stops_at_the_mtu() {
        for (len, mtu, padded) in [
            (0, 1412, 0),
            (1, 1412, 16),
            (1408, 1412, 1408),
            (1409, 1412, 1412),
            (1412, 1412, 1412),
            (1400, 1420, 1408),
        ] {
            assert_eq!(plain_padded(len, mtu), padded, "len {len}, mtu {mtu}");
        }
    }

    /// Two devices with a session; the second's peer is where `endpoint` says and may send from
    /// `allowed`.
    fn session(endpoint: SocketAddr, allowed: (&str, u8)) -> (Device, Device) {
        let [a, b] = [[1; 32], [2; 32]];
        let device = |private, peer: [u8; 32], endpoint, allowed: (&str, u8)| {
            let peer = PeerConfig {
                public: StaticKeys::new(peer).public,
                psk: [0; 32],
                endpoint,
                allowed_ips: vec![(allowed.0.parse().unwrap(), allowed.1)],
                persistent_keepalive: None,
                reserved: None,
            };
            Device::new(private, &[peer], Arc::new(Plain), Arc::new(Vanilla)).unwrap()
        };
        let one = device(a, b, Some(endpoint), ("0.0.0.0", 0));
        let two = device(b, a, None, allowed);
        let sent = one.initiate(&one.peers[0], Instant::now(), false);
        let mut initiation = sent.unwrap().pop().unwrap();
        let handled = two.handshake(&mut initiation, Kind::Initiation, 0, endpoint, false);
        let mut response = handled.reply.unwrap();
        one.handshake(&mut response, Kind::Response, 0, endpoint, false);
        (one, two)
    }

    /// The MTU need not be a multiple of 16: every datagram a super-packet is cut into must still
    /// be one the peer opens.
    #[tokio::test]
    async fn segments_of_any_mtu_are_opened_by_the_peer() {
        for mtu in [1280, 1408, 1412, 1419, 1420] {
            let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (one, two) = session(receiver.local_addr().unwrap(), ("0.0.0.0", 0));
            let nat = Arc::new(Nat::new(Vec::new(), Duration::from_secs(60)));
            let shared = Arc::new(Shared::new("test".into(), Arc::new(one), nat, vec![], mtu));
            let (near, far) = std::os::unix::net::UnixDatagram::pair().unwrap();
            near.set_nonblocking(true).unwrap();
            let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            #[allow(deprecated, reason = "the replacement requires unsafe code")]
            let tun = Arc::new(AsyncFd::new(OwnedFd::from(near)).unwrap());
            let task = ours_api::task::spawn(from_tun(shared, tun, Arc::new(sender), false));

            let payload = 3 * (mtu - 40) + 100;
            let mut packet = vec![0u8; 40 + payload];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&((40 + payload) as u16).to_be_bytes());
            packet[8] = 64;
            packet[9] = crate::nat::TCP;
            packet[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
            packet[32] = 0x50;
            packet[33] = 0x10;
            let hdr = VnetHdr {
                flags: 1,
                gso_type: 1,
                hdr_len: 40,
                gso_size: (mtu - 40) as u16,
                csum_start: 20,
                csum_offset: 16,
            };
            far.send(&[&hdr.encode()[..], &packet].concat()).unwrap();

            for (segment, len) in [mtu, mtu, mtu, 140].into_iter().enumerate() {
                let mut message = vec![0u8; 2048];
                let received = receiver.recv(&mut message);
                let received = tokio::time::timeout(Duration::from_secs(5), received).await;
                message.truncate(received.unwrap().unwrap());
                let index = session::receiver(&message).unwrap();
                let (_, keypair) = two.transport(index).unwrap();
                let opened = keypair.open(&mut message);
                assert_eq!(
                    opened,
                    Some((segment as u64, plain_padded(len, mtu))),
                    "MTU {mtu}, segment {segment}"
                );
            }
            task.abort();
        }
    }

    /// What a peer sends reaches the device once, and only from the addresses it is allowed.
    #[tokio::test]
    async fn a_peer_sends_once_and_from_its_own_addresses() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let source = socket.local_addr().unwrap();
        let (one, two) = session(source, ("10.0.0.2", 32));
        let shared = |device| {
            let own = vec!["10.0.0.1".parse().unwrap()];
            let nat = Arc::new(Nat::new(own, Duration::from_secs(60)));
            Shared::new("test".into(), Arc::new(device), nat, vec![], 1420)
        };
        let (one, two) = (shared(one), shared(two));
        let peer = &one.device.peers[0];
        let keypair = one.device.sending(peer).unwrap();
        let sealed = |from: [u8; 4]| {
            let mut packet = vec![0u8; 28];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&28u16.to_be_bytes());
            packet[9] = crate::nat::UDP;
            packet[12..16].copy_from_slice(&from);
            packet[16..20].copy_from_slice(&[10, 0, 0, 1]);
            let mut message = Vec::new();
            seal_one(&one, peer, &keypair, &mut message, &packet);
            message
        };
        let mut opener = Opener::default();
        let mut taken = |mut message: Vec<u8>| {
            let mut coalescer = Coalescer::default();
            let len = message.len();
            opener.open(
                &two,
                &socket,
                false,
                &mut message,
                len,
                source,
                0,
                &mut coalescer,
            );
            coalescer.writes.len()
        };
        let own = sealed([10, 0, 0, 2]);
        assert_eq!(taken(own.clone()), 1);
        assert_eq!(taken(own), 0, "a replayed message");
        assert_eq!(taken(sealed([10, 0, 0, 3])), 0, "another peer's address");
        let mut forged = sealed([10, 0, 0, 2]);
        *forged.last_mut().unwrap() ^= 1;
        assert_eq!(taken(forged), 0, "a forged message");
        assert_eq!(taken(sealed([10, 0, 0, 2])), 1);
    }

    /// Batches opened out of order are written in the order they came, and their buffers are
    /// used again.
    #[tokio::test]
    async fn the_pipeline_writes_batches_in_order() {
        let pipeline = Pipeline::new(1);
        let source = "192.0.2.1:1".parse().unwrap();
        let mut written = Vec::new();
        for _ in 0..3 {
            let mut batches = Vec::new();
            for len in 0..pipeline.limit {
                let buffer = pipeline.buffer().await;
                pipeline.push(buffer, len, source, 0);
                batches.push(pipeline.pop().await);
            }
            let full = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(std::pin::pin!(pipeline.buffer()).poll(cx).is_pending())
            });
            assert!(full.await, "more buffers than the limit");
            batches.rotate_left(1);
            for (mut batch, coalescer) in batches {
                batch.buffer[0] = batch.len as u8;
                pipeline.complete(batch.seq, batch.buffer, coalescer, |buffer, _| {
                    written.push(usize::from(buffer[0]))
                });
            }
        }
        let expected: Vec<usize> = (0..pipeline.limit).collect();
        assert_eq!(written, expected.repeat(3));
    }

    fn runs(sizes: &[usize]) -> Vec<usize> {
        let mut ends = Vec::new();
        let mut start = 0;
        while start < sizes.len() {
            start = run_end(sizes, start);
            ends.push(start);
        }
        ends
    }

    #[test]
    fn runs_are_equal_sizes_ended_by_a_shorter_one() {
        assert_eq!(runs(&[1400, 1400, 1400, 700]), [4]);
        assert_eq!(runs(&[1400, 1400, 700, 1400]), [3, 4]);
        assert_eq!(runs(&[100, 1400, 1400]), [1, 3]);
        assert_eq!(runs(&[1400, 1300, 1200]), [2, 3]);
        assert_eq!(runs(&[100; 70]), [MAX_SEGMENTS, 70]);
        assert_eq!(
            runs(&[1400; 50]),
            [46, 50],
            "{MAX_UDP_PAYLOAD} bytes at most"
        );
    }
}
