//! Two devices that complete a handshake in memory, then exchange data over a link the input
//! controls: datagrams are delivered, dropped, duplicated, reordered, flipped, cut or made up, and
//! time advances for the timers. An untouched datagram is opened once, in a session that has not
//! rolled over; whatever is opened, touched or not, is exactly what was sent and never opens
//! twice.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wireguard::awg::{Awg, Params};
use ours_wireguard::crypto::TAG_LEN;
use ours_wireguard::device::{Action, Device, PeerConfig};
use ours_wireguard::ext::{Kind, Plain, TRANSPORT_HEADER_LEN, Vanilla, Wire};
use ours_wireguard::session::receiver;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_OPS: usize = 96;
const MAX_QUEUE: usize = 48;

struct Datagram {
    to: usize,
    bytes: Vec<u8>,
    id: Option<u32>,
    touched: bool,
}

struct Net {
    devices: [Device; 2],
    addresses: [SocketAddr; 2],
    queue: Vec<Datagram>,
    sent: HashMap<u32, Vec<u8>>,
    got: HashSet<u32>,
    opened: HashSet<(usize, u32, u64)>,
    base: Instant,
    elapsed: Duration,
    strict: bool,
}

fn build(private: [u8; 32], peer: [u8; 32], psk: [u8; 32], wire: Arc<dyn Wire>) -> Device {
    let public = ours_wireguard::noise::StaticKeys::new(peer).public;
    let config = PeerConfig {
        public,
        psk,
        endpoint: Some("192.0.2.1:1".parse().unwrap()),
        allowed_ips: vec![("10.0.0.0".parse().unwrap(), 8)],
        ..Default::default()
    };
    Device::new(private, &[config], wire, Arc::new(Vanilla)).expect("a device")
}

impl Net {
    fn new(awg: bool, psk: [u8; 32]) -> Net {
        let wire = || -> Arc<dyn Wire> {
            if awg {
                let params = Params {
                    junk_count: 2,
                    junk_min: 4,
                    junk_max: 30,
                    prefix: [5, 6, 7, 8],
                    ..Params::default()
                };
                Arc::new(Awg::new(params).expect("valid parameters"))
            } else {
                Arc::new(Plain)
            }
        };
        let (a, b) = ([1; 32], [2; 32]);
        let devices = [build(a, b, psk, wire()), build(b, a, psk, wire())];
        Net {
            devices,
            addresses: ["192.0.2.1:1".parse().unwrap(), "192.0.2.2:2".parse().unwrap()],
            queue: Vec::new(),
            sent: HashMap::new(),
            got: HashSet::new(),
            opened: HashSet::new(),
            base: Instant::now(),
            elapsed: Duration::ZERO,
            strict: true,
        }
    }

    fn now(&self) -> Instant {
        self.base + self.elapsed
    }

    fn push(&mut self, to: usize, bytes: Vec<u8>, id: Option<u32>) {
        if self.queue.len() < MAX_QUEUE {
            self.queue.push(Datagram {
                to,
                bytes,
                id,
                touched: false,
            });
        }
    }

    /// Seals `packet` from device `from`, as the I/O around a device does.
    fn send(&mut self, from: usize, packet: &[u8], id: Option<u32>) {
        let device = &self.devices[from];
        let peer = &device.peers[0];
        let Some(keypair) = device.sending(peer) else {
            return;
        };
        let wire = device.wire().as_ref();
        let prefix = wire.prefix_len(Kind::Transport);
        let padded = packet.len().next_multiple_of(16);
        let mut message = vec![0; prefix + TRANSPORT_HEADER_LEN + padded + TAG_LEN];
        message[prefix + TRANSPORT_HEADER_LEN..][..packet.len()].copy_from_slice(packet);
        let Some(counter) = keypair.reserve(1) else {
            return;
        };
        let len = keypair.seal_padded(wire, counter, &mut message[prefix..], packet.len(), padded);
        message.truncate(prefix + len);
        peer.mark(&mut message[prefix..]);
        if !wire.plain() {
            wire.finish_transport(&mut message);
        }
        device.sent(peer, !packet.is_empty(), self.now());
        if let Some(id) = id {
            self.sent.insert(id, packet.to_vec());
        }
        self.push(1 - from, message, id);
    }

    fn deliver(&mut self, at: usize) {
        let Datagram {
            to,
            mut bytes,
            id,
            touched,
        } = self.queue.remove(at);
        let device = &self.devices[to];
        let source = self.addresses[1 - to];
        let now = self.now();
        let Some((kind, offset)) = device.wire().classify(&mut bytes) else {
            return;
        };
        if kind != Kind::Transport {
            let handled = device.handshake(&mut bytes, kind, offset, source, false);
            if let Some(reply) = handled.reply {
                self.push(1 - to, reply, None);
            }
            if handled.established.is_some() {
                self.send(to, &[], None);
            }
            return;
        }
        let opened = (|| {
            let message = bytes.get_mut(offset..)?;
            let (peer, keypair) = device.transport(receiver(message)?)?;
            let (counter, len) = keypair.open(message)?;
            if !keypair.accept(counter) {
                return None;
            }
            let confirmed = device.received(&peer, &keypair, source, len > 0, now);
            Some((keypair, counter, message[TRANSPORT_HEADER_LEN..][..len].to_vec(), confirmed))
        })();
        let Some((keypair, counter, plain, _)) = opened else {
            if let Some(id) = id
                && !touched
                && self.strict
                && !self.got.contains(&id)
            {
                panic!("untouched datagram {id} refused");
            }
            return;
        };
        assert!(
            self.opened.insert((to, keypair.local_index, counter)),
            "a counter opened twice"
        );
        if plain.is_empty() {
            return;
        }
        let id = u32::from_le_bytes(plain[..4].try_into().expect("an id"));
        let original = self.sent.get(&id).expect("opened what was never sent");
        assert_eq!(plain.len(), original.len().next_multiple_of(16));
        assert_eq!(&plain[..original.len()], original.as_slice(), "other plaintext");
        assert!(plain[original.len()..].iter().all(|&b| b == 0));
        assert!(self.got.insert(id), "packet {id} opened twice");
    }

    fn tick(&mut self, advance: Duration) {
        self.elapsed += advance;
        if self.elapsed >= Duration::from_secs(100) {
            self.strict = false;
        }
        let now = self.now();
        for from in 0..2 {
            for action in self.devices[from].tick(now) {
                match action {
                    Action::Initiate(_, datagrams) => {
                        self.strict = false;
                        for datagram in datagrams {
                            self.push(1 - from, datagram, None);
                        }
                    }
                    Action::Keepalive(_) => self.send(from, &[], None),
                }
            }
        }
    }

    fn drain(&mut self) {
        for _ in 0..64 {
            if self.queue.is_empty() {
                return;
            }
            self.deliver(0);
        }
    }
}

struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    fn byte(&mut self) -> u8 {
        let (&first, rest) = self.0.split_first().unwrap_or((&0, &[]));
        self.0 = rest;
        first
    }

    fn take(&mut self, n: usize) -> &[u8] {
        let n = n.min(self.0.len());
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        head
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Cursor(data);
    let flags = input.byte();
    let psk = if flags & 2 == 0 { [0; 32] } else { [7; 32] };
    let mut net = Net::new(flags & 1 != 0, psk);
    let now = net.now();
    for datagram in net.devices[0].initiate(&net.devices[0].peers[0], now, false).unwrap() {
        net.push(1, datagram, None);
    }
    net.drain();
    assert!(net.devices[0].sending(&net.devices[0].peers[0]).is_some());
    assert!(net.devices[1].sending(&net.devices[1].peers[0]).is_some());
    let mut next_id = 0u32;
    for _ in 0..MAX_OPS {
        if input.0.is_empty() {
            break;
        }
        let op = input.byte();
        let arg = usize::from(input.byte());
        let at = if net.queue.is_empty() { 0 } else { arg % net.queue.len() };
        match op % 12 {
            0 | 1 => {
                let len = 4 + arg * usize::from(input.byte()) % 1400;
                let mut packet = vec![op; len];
                packet[..4].copy_from_slice(&next_id.to_le_bytes());
                net.send(usize::from(op >> 7), &packet, Some(next_id));
                next_id += 1;
            }
            2 | 3 if !net.queue.is_empty() => net.deliver(at),
            4 if !net.queue.is_empty() => {
                net.queue.remove(at);
            }
            5 if !net.queue.is_empty() => {
                let (to, bytes, id, touched) = {
                    let d = &net.queue[at];
                    (d.to, d.bytes.clone(), d.id, d.touched)
                };
                net.push(to, bytes, id);
                if let Some(last) = net.queue.last_mut() {
                    last.touched = touched;
                }
            }
            6 if net.queue.len() > 1 => {
                let other = usize::from(input.byte()) % net.queue.len();
                net.queue.swap(at, other);
            }
            7 if !net.queue.is_empty() => {
                let edits = input.take(2 * (1 + arg % 4)).to_vec();
                let datagram = &mut net.queue[at];
                for edit in edits.as_chunks::<2>().0 {
                    let len = datagram.bytes.len().max(1);
                    if let Some(byte) = datagram.bytes.get_mut(usize::from(edit[0]) % len) {
                        *byte ^= edit[1];
                    }
                }
                datagram.touched = true;
            }
            8 if !net.queue.is_empty() => {
                let datagram = &mut net.queue[at];
                datagram.bytes.truncate(arg % (datagram.bytes.len() + 1));
                datagram.touched = true;
            }
            9 => {
                let junk = input.take(arg % 200).to_vec();
                net.push(usize::from(op >> 7), junk, None);
                if let Some(last) = net.queue.last_mut() {
                    last.touched = true;
                }
            }
            10 => net.tick(Duration::from_millis(arg as u64 * 500)),
            11 => net.drain(),
            _ => {}
        }
    }
    net.drain();
});
