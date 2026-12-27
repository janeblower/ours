//! The packet work of a TUN device with `IFF_VNET_HDR` offloads, as wireguard-go's
//! `tun_offload_linux.go` does it: what the kernel hands over as one TCP or UDP super-packet is
//! split into segments with their checksums before sealing, and opened TCP segments of one flow
//! are joined back into one super-packet the kernel takes in a single write.
//!
//! A port of wireguard-go: Copyright (C) 2017-2025 WireGuard LLC; MIT, see
//! `LICENSES/wireguard-go.txt` and `NOTICE`.

/// `struct virtio_net_hdr`, as the kernel writes it before every packet.
pub const VNET_HDR_LEN: usize = 10;
pub const FLAG_NEEDS_CSUM: u8 = 1;
pub const GSO_NONE: u8 = 0;
pub const GSO_TCPV4: u8 = 1;
pub const GSO_TCPV6: u8 = 4;
pub const GSO_UDP_L4: u8 = 5;
const GSO_ECN: u8 = 0x80;

/// The largest packet the kernel takes or hands over in one piece.
pub const MAX_PACKET: usize = 65535;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VnetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VnetHdr {
    pub fn decode(bytes: &[u8]) -> Option<VnetHdr> {
        let word = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        (bytes.len() >= VNET_HDR_LEN).then(|| VnetHdr {
            flags: bytes[0],
            gso_type: bytes[1],
            hdr_len: word(2),
            gso_size: word(4),
            csum_start: word(6),
            csum_offset: word(8),
        })
    }

    pub fn encode(&self) -> [u8; VNET_HDR_LEN] {
        let mut out = [0u8; VNET_HDR_LEN];
        out[0] = self.flags;
        out[1] = self.gso_type;
        out[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        out[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        out[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        out[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
        out
    }
}

/// The ones' complement sum of `bytes` as big-endian 16-bit words, not folded.
pub fn sum(bytes: &[u8], initial: u64) -> u64 {
    let mut lanes = [initial, 0, 0, 0];
    let (chunks, rest) = bytes.as_chunks::<16>();
    for chunk in chunks {
        let (words, _) = chunk.as_chunks::<4>();
        for (lane, word) in lanes.iter_mut().zip(words) {
            *lane += u64::from(u32::from_be_bytes(*word));
        }
    }
    let mut total = lanes.iter().fold(0u64, |total, lane| {
        let (sum, carry) = total.overflowing_add(*lane);
        sum + u64::from(carry)
    });
    let (words, last) = rest.as_chunks::<2>();
    for word in words {
        total += u64::from(u16::from_be_bytes(*word));
    }
    if let [last] = last {
        total += u64::from(*last) << 8;
    }
    total
}

pub fn fold(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// The sum of the pseudo-header of a transport segment of `len` bytes.
pub fn pseudo(source: &[u8], destination: &[u8], protocol: u8, len: usize) -> u64 {
    sum(destination, sum(source, 0)) + u64::from(protocol) + len as u64
}

const TCP: u8 = 6;
const UDP: u8 = 17;

/// The IP version, header length, protocol and the offsets of the addresses in `packet`.
struct Ip {
    v6: bool,
    header: usize,
    protocol: u8,
}

fn ip(packet: &[u8]) -> Option<Ip> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            (header >= 20 && packet.len() >= header).then_some(Ip {
                v6: false,
                header,
                protocol: packet[9],
            })
        }
        6 if packet.len() >= 40 => Some(Ip {
            v6: true,
            header: 40,
            protocol: packet[6],
        }),
        _ => None,
    }
}

fn addresses(packet: &[u8], v6: bool) -> (&[u8], &[u8]) {
    if v6 {
        (&packet[8..24], &packet[24..40])
    } else {
        (&packet[12..16], &packet[16..20])
    }
}

fn set_ip_len(packet: &mut [u8], v6: bool, total: usize) {
    if v6 {
        packet[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
    } else {
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[10..12].fill(0);
        let header = usize::from(packet[0] & 0x0f) * 4;
        let checksum = !fold(sum(&packet[..header], 0));
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    }
}

/// The source and destination of an IP packet, for cryptokey routing.
pub fn source(packet: &[u8]) -> Option<std::net::IpAddr> {
    let ip = ip(packet)?;
    let (source, _) = addresses(packet, ip.v6);
    Some(address(source))
}

pub fn destination(packet: &[u8]) -> Option<std::net::IpAddr> {
    let ip = ip(packet)?;
    let (_, destination) = addresses(packet, ip.v6);
    Some(address(destination))
}

fn address(bytes: &[u8]) -> std::net::IpAddr {
    match <[u8; 4]>::try_from(bytes) {
        Ok(v4) => v4.into(),
        Err(_) => <[u8; 16]>::try_from(bytes).expect("16 bytes").into(),
    }
}

/// The length the IP header says the packet is; the rest of `packet` is padding.
pub fn ip_len(packet: &[u8]) -> Option<usize> {
    let ip = ip(packet)?;
    let len = if ip.v6 {
        40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]))
    } else {
        usize::from(u16::from_be_bytes([packet[2], packet[3]]))
    };
    (len <= packet.len() && len >= ip.header).then_some(len)
}

#[derive(Debug, PartialEq, Eq)]
pub enum SplitError {
    Malformed,
    /// More segments than `max` or than `out` holds.
    TooMany,
}

/// Splits a packet the kernel handed over with `hdr` into the segments it stands for, each
/// complete with its checksums: segment `i` goes to `out[i * stride + headroom..]`, its length
/// into `lens`. Every segment but the last has the same length.
pub fn split(
    hdr: &VnetHdr,
    packet: &mut [u8],
    out: &mut [u8],
    stride: usize,
    headroom: usize,
    lens: &mut Vec<usize>,
) -> Result<(), SplitError> {
    lens.clear();
    let gso = hdr.gso_type & !GSO_ECN;
    if gso == GSO_NONE {
        if hdr.flags & FLAG_NEEDS_CSUM != 0 {
            let start = usize::from(hdr.csum_start);
            let at = start + usize::from(hdr.csum_offset);
            if at + 2 > packet.len() {
                return Err(SplitError::Malformed);
            }
            let checksum = !fold(sum(&packet[start..], 0));
            packet[at..at + 2].copy_from_slice(&checksum.to_be_bytes());
        }
        let slot = out
            .get_mut(headroom..headroom + packet.len())
            .ok_or(SplitError::TooMany)?;
        slot.copy_from_slice(packet);
        lens.push(packet.len());
        return Ok(());
    }
    let ip = ip(packet).ok_or(SplitError::Malformed)?;
    let transport = usize::from(hdr.csum_start);
    let (header, protocol) = match gso {
        GSO_TCPV4 | GSO_TCPV6 if ip.protocol == TCP => (
            transport + tcp_header_len(packet, transport).ok_or(SplitError::Malformed)?,
            TCP,
        ),
        GSO_UDP_L4 if ip.protocol == UDP => (transport + 8, UDP),
        _ => return Err(SplitError::Malformed),
    };
    let mss = usize::from(hdr.gso_size);
    if header > packet.len() || mss == 0 || transport < ip.header {
        return Err(SplitError::Malformed);
    }
    let payload = &packet[header..];
    let first_seq = u32::from_be_bytes(
        packet[transport + 4..transport + 8]
            .try_into()
            .expect("four bytes"),
    );
    let first_id = u16::from_be_bytes([packet[4], packet[5]]);
    let flags = if protocol == TCP {
        packet[transport + 13]
    } else {
        0
    };
    let (source, destination) = addresses(packet, ip.v6);
    let pseudo_base = sum(destination, sum(source, 0)) + u64::from(protocol);
    for index in 0..payload.len().div_ceil(mss).max(1) {
        let chunk = &payload[index * mss..payload.len().min((index + 1) * mss)];
        let at = index * stride + headroom;
        let len = header + chunk.len();
        let segment = out.get_mut(at..at + len).ok_or(SplitError::TooMany)?;
        segment[..header].copy_from_slice(&packet[..header]);
        segment[header..].copy_from_slice(chunk);
        if !ip.v6 {
            segment[4..6].copy_from_slice(&first_id.wrapping_add(index as u16).to_be_bytes());
        }
        set_ip_len(segment, ip.v6, len);
        let segment_transport = &mut segment[transport..];
        if protocol == TCP {
            let seq = first_seq.wrapping_add((index * mss) as u32);
            segment_transport[4..8].copy_from_slice(&seq.to_be_bytes());
            let last = (index + 1) * mss >= payload.len();
            let mut segment_flags = flags;
            if !last {
                segment_flags &= !(0x01 | 0x08);
            }
            if index > 0 {
                segment_flags &= !0x80;
            }
            segment_transport[13] = segment_flags;
            segment_transport[16..18].fill(0);
        } else {
            segment_transport[4..6].copy_from_slice(&((len - transport) as u16).to_be_bytes());
            segment_transport[6..8].fill(0);
        }
        let checksum = !fold(sum(
            segment_transport,
            pseudo_base + (len - transport) as u64,
        ));
        let field = if protocol == TCP { 16 } else { 6 };
        let checksum = if protocol == UDP && checksum == 0 {
            0xffff
        } else {
            checksum
        };
        segment_transport[field..field + 2].copy_from_slice(&checksum.to_be_bytes());
        lens.push(len);
    }
    Ok(())
}

/// The length of the first segment `split` makes of `packet`: every one but the last has it.
pub fn segment_len(hdr: &VnetHdr, packet: &[u8]) -> Option<usize> {
    let transport = usize::from(hdr.csum_start);
    let header = match hdr.gso_type & !GSO_ECN {
        GSO_NONE => return Some(packet.len()),
        GSO_TCPV4 | GSO_TCPV6 => transport + tcp_header_len(packet, transport)?,
        GSO_UDP_L4 => transport + 8,
        _ => return None,
    };
    Some((header + usize::from(hdr.gso_size)).min(packet.len()))
}

/// One write to the TUN device: a packet at `head` in the batch buffer, and with a coalesced TCP
/// flow, the payloads of the segments that follow it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Write {
    pub vnet: [u8; VNET_HDR_LEN],
    pub head: (usize, usize),
    /// A range of `Coalescer::tails`.
    pub tails: (usize, usize),
}

struct Open {
    write: usize,
    v6: bool,
    transport: usize,
    header: usize,
    mss: usize,
    total: usize,
    next_seq: u32,
    closed: bool,
    push: bool,
}

/// Joins consecutive TCP segments of a flow into super-packets, keeping every flow's order.
#[derive(Default)]
pub struct Coalescer {
    pub writes: Vec<Write>,
    pub tails: Vec<(usize, usize)>,
    open: Vec<Open>,
    /// Per write, the segments that follow it, until `finish` lays them out in `tails`.
    pending: Vec<Vec<(usize, usize)>>,
}

fn same_flow(
    buffer: &[u8],
    a: (usize, usize),
    b: (usize, usize),
    transport: usize,
    v6: bool,
) -> bool {
    let a = &buffer[a.0..a.0 + a.1];
    let b = &buffer[b.0..b.0 + b.1];
    let (address_start, address_end) = if v6 { (8, 40) } else { (12, 20) };
    a[address_start..address_end] == b[address_start..address_end]
        && a[transport..transport + 4] == b[transport..transport + 4]
}

impl Coalescer {
    pub fn clear(&mut self) {
        self.writes.clear();
        self.tails.clear();
        self.open.clear();
        for pending in &mut self.pending {
            pending.clear();
        }
    }

    /// Adds the packet at `buffer[start..start + len]`.
    pub fn push(&mut self, buffer: &mut [u8], start: usize, len: usize) {
        // The kernel takes the checksum of a coalesced packet on trust, so a segment that
        // arrived corrupted must reach it as it is.
        let valid = checksums_valid(&buffer[start..start + len]);
        if let Some(index) = valid.then(|| self.join(buffer, start, len)).flatten() {
            let (write, header) = (self.open[index].write, self.open[index].header);
            self.pending[write].push((start + header, len - header));
            return;
        }
        let write = self.writes.len();
        self.writes.push(Write {
            vnet: [0; VNET_HDR_LEN],
            head: (start, len),
            tails: (0, 0),
        });
        if self.pending.len() <= write {
            self.pending.resize_with(write + 1, Vec::new);
        }
        if let Some(open) = valid.then(|| tcp_open(buffer, start, len, write)).flatten() {
            for other in self.open.iter_mut().filter(|other| {
                !other.closed && other.v6 == open.v6 && other.transport == open.transport
            }) {
                if same_flow(
                    buffer,
                    self.writes[other.write].head,
                    (start, len),
                    open.transport,
                    open.v6,
                ) {
                    other.closed = true;
                }
            }
            self.open.push(open);
        }
    }

    /// The open flow the segment at `start` continues, which takes it in.
    fn join(&mut self, buffer: &[u8], start: usize, len: usize) -> Option<usize> {
        let packet = &buffer[start..start + len];
        let ip = ip(packet)?;
        if ip.protocol != TCP
            || ip_len(packet)? != len
            || (!ip.v6 && u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0)
        {
            return None;
        }
        let transport = ip.header;
        let header = transport + tcp_header_len(packet, transport)?;
        let payload = len.checked_sub(header)?;
        let flags = packet[transport + 13];
        if payload == 0 || flags & !(0x10 | 0x08) != 0 {
            return None;
        }
        let seq = u32::from_be_bytes(packet[transport + 4..transport + 8].try_into().ok()?);
        let index = self.open.iter().position(|open| {
            if open.closed
                || open.v6 != ip.v6
                || open.transport != transport
                || open.header != header
            {
                return false;
            }
            let head = &buffer[self.writes[open.write].head.0..];
            let same_addresses = if ip.v6 {
                head[8..40] == packet[8..40]
            } else {
                head[12..20] == packet[12..20]
            };
            // Ports, the acknowledgement, the window and the options must match; the IP header
            // fields the kernel's GRO compares too.
            let same_ip = if ip.v6 {
                head[0..4] == packet[0..4] && head[7] == packet[7]
            } else {
                head[1] == packet[1] && head[8] == packet[8] && head[6] & 0x40 == packet[6] & 0x40
            };
            same_addresses
                && same_ip
                && head[transport..transport + 4] == packet[transport..transport + 4]
                && head[transport + 8..transport + 12] == packet[transport + 8..transport + 12]
                && head[transport + 14..transport + 16] == packet[transport + 14..transport + 16]
                && head[transport + 20..header] == packet[transport + 20..header]
        })?;
        let open = &mut self.open[index];
        if seq != open.next_seq || payload > open.mss || open.total + payload > MAX_PACKET {
            open.closed = true;
            return None;
        }
        open.total += payload;
        open.next_seq = seq.wrapping_add(payload as u32);
        // A shorter segment or a push ends what the flow can take in.
        if payload < open.mss || flags & 0x08 != 0 {
            open.closed = true;
            open.push = flags & 0x08 != 0;
        }
        Some(index)
    }

    /// Lays the writes out: each head gets its vnet header and, if segments joined it, the
    /// lengths and checksum fields of the super-packet.
    pub fn finish(&mut self, buffer: &mut [u8]) {
        for write in 0..self.writes.len() {
            let tails_start = self.tails.len();
            let pending = &mut self.pending[write];
            let extra: usize = pending.iter().map(|(_, len)| len).sum();
            self.tails.extend_from_slice(pending);
            pending.clear();
            let (start, len) = self.writes[write].head;
            let packet = &mut buffer[start..start + len];
            let open = self.open.iter().find(|open| open.write == write);
            let vnet = match (open, ip(packet)) {
                (Some(open), Some(ip)) => {
                    let total = len + extra;
                    set_ip_len(packet, ip.v6, total);
                    if open.closed && open.push {
                        packet[open.transport + 13] |= 0x08;
                    }
                    let (source, destination) = addresses(packet, ip.v6);
                    let partial = fold(pseudo(source, destination, TCP, total - open.transport));
                    packet[open.transport + 16..open.transport + 18]
                        .copy_from_slice(&partial.to_be_bytes());
                    VnetHdr {
                        flags: FLAG_NEEDS_CSUM,
                        gso_type: if extra == 0 {
                            GSO_NONE
                        } else if ip.v6 {
                            GSO_TCPV6
                        } else {
                            GSO_TCPV4
                        },
                        hdr_len: open.header as u16,
                        gso_size: if extra == 0 { 0 } else { open.mss as u16 },
                        csum_start: open.transport as u16,
                        csum_offset: 16,
                    }
                }
                _ => VnetHdr::default(),
            };
            let write = &mut self.writes[write];
            write.vnet = vnet.encode();
            write.tails = (tails_start, self.tails.len());
        }
    }
}

/// The TCP header length the data offset gives; `None` below the 20 fixed bytes, which a peer
/// may send and the flags and checksum would then be read and written past.
fn tcp_header_len(packet: &[u8], transport: usize) -> Option<usize> {
    let len = usize::from(*packet.get(transport + 12)? >> 4) * 4;
    (len >= 20).then_some(len)
}

/// Whether `packet` is TCP with right TCP and, over IPv4, IP checksums.
fn checksums_valid(packet: &[u8]) -> bool {
    let Some(ip) = ip(packet).filter(|ip| ip.protocol == TCP) else {
        return false;
    };
    let (source, destination) = addresses(packet, ip.v6);
    let transport = pseudo(source, destination, TCP, packet.len() - ip.header);
    fold(sum(&packet[ip.header..], transport)) == 0xffff
        && (ip.v6 || fold(sum(&packet[..ip.header], 0)) == 0xffff)
}

fn tcp_open(buffer: &[u8], start: usize, len: usize, write: usize) -> Option<Open> {
    let packet = &buffer[start..start + len];
    let ip = ip(packet)?;
    if ip.protocol != TCP || ip_len(packet)? != len {
        return None;
    }
    if !ip.v6 && u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
        return None;
    }
    let transport = ip.header;
    let header = transport + tcp_header_len(packet, transport)?;
    let payload = len.checked_sub(header)?;
    let flags = packet[transport + 13];
    let seq = u32::from_be_bytes(packet[transport + 4..transport + 8].try_into().ok()?);
    let joinable = payload > 0 && flags & !(0x10) == 0;
    Some(Open {
        write,
        v6: ip.v6,
        transport,
        header,
        mss: payload,
        total: len,
        next_seq: seq.wrapping_add(payload as u32),
        closed: !joinable,
        push: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `packet` with its TCP checksum filled in.
    fn checksummed(mut packet: Vec<u8>) -> Vec<u8> {
        let ip = ip(&packet).unwrap();
        let at = ip.header + 16;
        packet[at..at + 2].fill(0);
        let (source, destination) = addresses(&packet, ip.v6);
        let pseudo = pseudo(source, destination, TCP, packet.len() - ip.header);
        let checksum = !fold(sum(&packet[ip.header..], pseudo));
        packet[at..at + 2].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    /// A TCP/IPv4 packet with `payload` and right checksums.
    fn tcp4(seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[6] = 0x40;
        packet[8] = 64;
        packet[9] = TCP;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        packet[20..22].copy_from_slice(&1234u16.to_be_bytes());
        packet[22..24].copy_from_slice(&80u16.to_be_bytes());
        packet[24..28].copy_from_slice(&seq.to_be_bytes());
        packet[28..32].copy_from_slice(&7u32.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = flags;
        packet[34..36].copy_from_slice(&512u16.to_be_bytes());
        packet.extend_from_slice(payload);
        let len = packet.len();
        set_ip_len(&mut packet, false, len);
        checksummed(packet)
    }

    #[test]
    fn a_tcp_header_shorter_than_twenty_bytes_is_malformed() {
        let mut packet = tcp4(1000, 0x18, &[0; 100]);
        packet[32] = 2 << 4;
        let hdr = VnetHdr {
            flags: FLAG_NEEDS_CSUM,
            gso_type: GSO_TCPV4,
            hdr_len: 28,
            gso_size: 10,
            csum_start: 20,
            csum_offset: 16,
        };
        let mut out = vec![0u8; 1500 * 16];
        let mut lens = Vec::new();
        assert!(matches!(
            split(&hdr, &mut packet, &mut out, 1500, 0, &mut lens),
            Err(SplitError::Malformed)
        ));
        assert_eq!(segment_len(&hdr, &packet), None);
    }

    #[test]
    fn a_super_packet_without_payload_stays_whole() {
        let mut packet = tcp4(1000, 0x11, &[]);
        let hdr = VnetHdr {
            flags: FLAG_NEEDS_CSUM,
            gso_type: GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1400,
            csum_start: 20,
            csum_offset: 16,
        };
        let mut out = vec![0u8; 1500];
        let mut lens = Vec::new();
        split(&hdr, &mut packet, &mut out, 1500, 0, &mut lens).unwrap();
        assert_eq!(lens, [40]);
        assert!(checksums_valid(&out[..40]));
        assert_eq!(out[33], 0x11);
    }

    #[test]
    fn a_super_packet_splits_into_valid_segments_and_joins_back() {
        let payload: Vec<u8> = (0..4000u32).map(|i| (i * 7) as u8).collect();
        let mut packet = tcp4(1000, 0x18, &payload);
        let (source, destination) = addresses(&packet, false);
        let partial = fold(pseudo(source, destination, TCP, packet.len() - 20));
        packet[36..38].copy_from_slice(&partial.to_be_bytes());
        let hdr = VnetHdr {
            flags: FLAG_NEEDS_CSUM,
            gso_type: GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1400,
            csum_start: 20,
            csum_offset: 16,
        };
        let stride = 1500;
        let mut out = vec![0u8; stride * 4];
        let mut lens = Vec::new();
        split(&hdr, &mut packet, &mut out, stride, 16, &mut lens).unwrap();
        assert_eq!(lens, [1440, 1440, 1240]);
        let mut joined = Vec::new();
        for (index, len) in lens.iter().enumerate() {
            let segment = &out[index * stride + 16..index * stride + 16 + len];
            assert!(checksums_valid(segment), "segment {index}");
            let flags = segment[33];
            assert_eq!(
                flags & 0x08 != 0,
                index == 2,
                "PSH only on the last segment"
            );
            joined.extend_from_slice(&segment[40..]);
        }
        assert_eq!(joined, payload);

        let mut coalescer = Coalescer::default();
        for (index, len) in lens.iter().enumerate() {
            coalescer.push(&mut out, index * stride + 16, *len);
        }
        coalescer.finish(&mut out);
        assert_eq!(coalescer.writes.len(), 1);
        let write = &coalescer.writes[0];
        let vnet = VnetHdr::decode(&write.vnet).unwrap();
        assert_eq!(
            (vnet.gso_type, vnet.gso_size, vnet.csum_start, vnet.hdr_len),
            (GSO_TCPV4, 1400, 20, 40)
        );
        let mut rebuilt = out[write.head.0..write.head.0 + write.head.1].to_vec();
        for (start, len) in &coalescer.tails[write.tails.0..write.tails.1] {
            rebuilt.extend_from_slice(&out[*start..start + len]);
        }
        assert_eq!(&rebuilt[40..], &payload[..]);
        assert_eq!(ip_len(&rebuilt), Some(rebuilt.len()));
        assert_ne!(rebuilt[33] & 0x08, 0);
    }

    /// A TCP/IPv6 packet with `payload`.
    fn tcp6(seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let v4 = tcp4(seq, flags, payload);
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((v4.len() - 20) as u16).to_be_bytes());
        packet[6] = TCP;
        packet[7] = 64;
        packet[23] = 1;
        packet[39] = 2;
        packet.extend_from_slice(&v4[20..]);
        checksummed(packet)
    }

    #[test]
    fn a_tcp6_super_packet_splits_into_valid_segments() {
        let payload: Vec<u8> = (0..3000u32).map(|i| (i * 11) as u8).collect();
        let mut packet = tcp6(u32::MAX - 100, 0x99, &payload);
        let hdr = VnetHdr {
            flags: FLAG_NEEDS_CSUM,
            gso_type: GSO_TCPV6 | GSO_ECN,
            hdr_len: 60,
            gso_size: 1400,
            csum_start: 40,
            csum_offset: 16,
        };
        assert_eq!(segment_len(&hdr, &packet), Some(1460));
        let mut out = vec![0u8; 1500 * 3];
        let mut lens = Vec::new();
        split(&hdr, &mut packet, &mut out, 1500, 0, &mut lens).unwrap();
        assert_eq!(lens, [1460, 1460, 260]);
        let mut joined = Vec::new();
        for (index, len) in lens.iter().enumerate() {
            let segment = &out[index * 1500..index * 1500 + len];
            assert!(checksums_valid(segment), "segment {index}");
            assert_eq!(ip_len(segment), Some(*len), "segment {index}");
            let seq = u32::from_be_bytes(segment[44..48].try_into().unwrap());
            assert_eq!(seq, (u32::MAX - 100).wrapping_add(index as u32 * 1400));
            // CWR belongs to the first segment, PSH and FIN to the last.
            assert_eq!(segment[53], [0x90, 0x10, 0x19][index], "segment {index}");
            joined.extend_from_slice(&segment[60..]);
        }
        assert_eq!(joined, payload);
        assert_eq!(
            split(&hdr, &mut packet, &mut out[..3000], 1500, 0, &mut lens),
            Err(SplitError::TooMany)
        );
    }

    #[test]
    fn a_udp_super_packet_splits_into_valid_datagrams() {
        let payload: Vec<u8> = (0..2500u32).map(|i| (i * 5) as u8).collect();
        for v6 in [false, true] {
            let mut packet = match v6 {
                false => tcp4(0, 0, &[])[..20].to_vec(),
                true => tcp6(0, 0, &[])[..40].to_vec(),
            };
            let transport = packet.len();
            packet[if v6 { 6 } else { 9 }] = UDP;
            packet.extend_from_slice(&[0x12, 0x34, 0, 53, 0, 0, 0, 0]);
            packet.extend_from_slice(&payload);
            let len = packet.len();
            set_ip_len(&mut packet, v6, len);
            let hdr = VnetHdr {
                flags: FLAG_NEEDS_CSUM,
                gso_type: GSO_UDP_L4,
                hdr_len: transport as u16 + 8,
                gso_size: 1200,
                csum_start: transport as u16,
                csum_offset: 6,
            };
            let header = transport + 8;
            assert_eq!(segment_len(&hdr, &packet), Some(header + 1200));
            let mut out = vec![0u8; 1500 * 3];
            let mut lens = Vec::new();
            split(&hdr, &mut packet, &mut out, 1500, 0, &mut lens).unwrap();
            assert_eq!(lens, [header + 1200, header + 1200, header + 100]);
            let mut joined = Vec::new();
            for (index, len) in lens.iter().enumerate() {
                let datagram = &out[index * 1500..index * 1500 + len];
                assert_eq!(ip_len(datagram), Some(*len), "v6 {v6}, {index}");
                let udp = &datagram[transport..];
                assert_eq!(&udp[..4], &[0x12, 0x34, 0, 53], "v6 {v6}, {index}");
                assert_eq!(udp[4..6], (udp.len() as u16).to_be_bytes());
                let (source, destination) = addresses(datagram, v6);
                assert_eq!(
                    fold(sum(udp, pseudo(source, destination, UDP, udp.len()))),
                    0xffff,
                    "v6 {v6}, {index}"
                );
                if !v6 {
                    assert_eq!(fold(sum(&datagram[..20], 0)), 0xffff, "{index}");
                    assert_eq!(datagram[4..6], (index as u16).to_be_bytes());
                }
                joined.extend_from_slice(&udp[8..]);
            }
            assert_eq!(joined, payload, "v6 {v6}");
        }
    }

    /// A peer that authenticated sends any packet it likes: one cut short, garbled or padded,
    /// before or after a segment of its flow, is coalesced or passed alone without a panic.
    #[test]
    fn hostile_segments_are_coalesced_or_passed() {
        for segment in [tcp4(1000, 0x10, &[1; 100]), tcp6(1000, 0x10, &[1; 100])] {
            let next = [&segment[..], &[2; 100]].concat();
            crate::hostile::hostile_inputs(&segment, |packet| {
                let _ = (source(packet), destination(packet), ip_len(packet));
                for order in [
                    [packet, &segment[..]],
                    [&segment[..], packet],
                    [packet, packet],
                ] {
                    let mut buffer = [order[0], order[1], &next].concat();
                    let mut coalescer = Coalescer::default();
                    let mut start = 0;
                    for len in [order[0].len(), order[1].len(), next.len()] {
                        if ip_len(&buffer[start..start + len]) == Some(len) {
                            coalescer.push(&mut buffer, start, len);
                        }
                        start += len;
                    }
                    coalescer.finish(&mut buffer);
                }
            });
        }
    }

    #[test]
    fn a_segment_with_a_wrong_checksum_is_passed_as_it_is() {
        let lone = tcp4(0, 0x10, &[1; 100]);
        let mut corrupted = lone.clone();
        corrupted[50] ^= 1;
        let mut buffer = corrupted.clone();
        let mut coalescer = Coalescer::default();
        coalescer.push(&mut buffer, 0, lone.len());
        coalescer.finish(&mut buffer);
        assert_eq!(coalescer.writes[0].vnet, [0; VNET_HDR_LEN]);
        assert_eq!(buffer, corrupted);

        let mut buffer = [tcp4(0, 0x10, &[1; 100]), corrupted.clone()].concat();
        buffer[lone.len() + 24..lone.len() + 28].copy_from_slice(&100u32.to_be_bytes());
        let mut coalescer = Coalescer::default();
        coalescer.push(&mut buffer, 0, lone.len());
        coalescer.push(&mut buffer, lone.len(), lone.len());
        coalescer.finish(&mut buffer);
        assert_eq!(
            coalescer.writes.len(),
            2,
            "the corrupted segment joined the head"
        );
    }

    #[test]
    fn a_gap_or_another_flow_starts_a_new_write() {
        let mut buffer = Vec::new();
        let mut at = Vec::new();
        for (seq, payload) in [
            (0u32, 100usize),
            (100, 100),
            (300, 100),
            (400, 50),
            (450, 100),
        ] {
            let packet = tcp4(seq, 0x10, &vec![1u8; payload]);
            at.push((buffer.len(), packet.len()));
            buffer.extend_from_slice(&packet);
        }
        let mut coalescer = Coalescer::default();
        for (start, len) in &at {
            coalescer.push(&mut buffer, *start, *len);
        }
        coalescer.finish(&mut buffer);
        let segments: Vec<usize> = coalescer
            .writes
            .iter()
            .map(|write| 1 + write.tails.1 - write.tails.0)
            .collect();
        // 0+100 join; 300 is past a gap; 400 joins it and, being short, ends it; 450 is alone.
        assert_eq!(segments, [2, 2, 1]);
    }
}
