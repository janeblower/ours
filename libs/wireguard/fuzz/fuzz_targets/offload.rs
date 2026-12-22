//! Segmentation and coalescing of TUN packets. Arbitrary headers and packets must be split or
//! refused; a TCP packet split at any size must carry its payload whole in segments with valid
//! checksums, and those segments coalesced again must carry it whole in order. A segment
//! corrupted on the way is coalesced with none and passed on as it came.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_wireguard::offload::{
    Coalescer, GSO_TCPV4, GSO_TCPV6, VNET_HDR_LEN, VnetHdr, fold, pseudo, segment_len, split, sum,
};

const STRIDE: usize = 2048;
const HEADROOM: usize = 16;

fn raw(data: &[u8]) {
    let Some(hdr) = VnetHdr::decode(data) else {
        return;
    };
    let mut packet = data[VNET_HDR_LEN..].to_vec();
    let first = segment_len(&hdr, &packet);
    let mut out = vec![0; 64 * STRIDE];
    let mut lens = Vec::new();
    if split(&hdr, &mut packet, &mut out, STRIDE, HEADROOM, &mut lens).is_ok() {
        assert!(!lens.is_empty());
        if let Some(first) = first {
            assert_eq!(lens[0], first);
        }
    }
}

fn tcp_packet(v6: bool, flags: u8, seq: u32, payload: &[u8]) -> Vec<u8> {
    let ip = if v6 { 40 } else { 20 };
    let mut packet = vec![0; ip + 20];
    if v6 {
        packet[0] = 0x60;
        packet[6] = 6;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&[0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40].copy_from_slice(&[0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    } else {
        packet[0] = 0x45;
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    }
    packet[ip..ip + 2].copy_from_slice(&1000u16.to_be_bytes());
    packet[ip + 2..ip + 4].copy_from_slice(&2000u16.to_be_bytes());
    packet[ip + 4..ip + 8].copy_from_slice(&seq.to_be_bytes());
    packet[ip + 12] = 5 << 4;
    packet[ip + 13] = flags;
    packet[ip + 14..ip + 16].copy_from_slice(&512u16.to_be_bytes());
    packet.extend_from_slice(payload);
    let total = packet.len();
    if v6 {
        packet[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
    } else {
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    }
    packet
}

fn structured(data: &[u8]) {
    let [mode, flags, s0, s1, s2, s3, mss0, mss1, rest @ ..] = data else {
        return;
    };
    let v6 = mode & 2 != 0;
    let mss = usize::from(u16::from_le_bytes([*mss0, *mss1]) % 1400) + 1;
    let payload = &rest[..rest.len().min(8000)];
    let seq = u32::from_le_bytes([*s0, *s1, *s2, *s3]);
    let ip = if v6 { 40 } else { 20 };
    let mut packet = tcp_packet(v6, *flags & 0x0f | 0x10, seq, payload);
    let hdr = VnetHdr {
        flags: 1,
        gso_type: if v6 { GSO_TCPV6 } else { GSO_TCPV4 },
        hdr_len: (ip + 20) as u16,
        gso_size: mss as u16,
        csum_start: ip as u16,
        csum_offset: 16,
    };
    let mut out = vec![0; 8002 * STRIDE];
    let mut lens = Vec::new();
    split(&hdr, &mut packet, &mut out, STRIDE, HEADROOM, &mut lens).expect("a fit");
    let header = ip + 20;
    let mut joined = Vec::new();
    for (index, &len) in lens.iter().enumerate() {
        let segment = &out[index * STRIDE + HEADROOM..][..len];
        let body = &segment[header..];
        assert!(body.len() <= mss && (index + 1 == lens.len() || body.len() == mss));
        let (source, destination) = if v6 {
            (&segment[8..24], &segment[24..40])
        } else {
            (&segment[12..16], &segment[16..20])
        };
        let total = if v6 {
            usize::from(u16::from_be_bytes([segment[4], segment[5]])) + 40
        } else {
            usize::from(u16::from_be_bytes([segment[2], segment[3]]))
        };
        assert_eq!(total, len);
        let check = fold(sum(&segment[ip..], pseudo(source, destination, 6, len - ip)));
        assert_eq!(check, 0xffff, "segment checksum");
        joined.extend_from_slice(body);
    }
    assert_eq!(joined, payload);

    let mut buffer = vec![0; lens.iter().sum::<usize>()];
    let mut starts = Vec::new();
    let mut at = 0;
    for (index, &len) in lens.iter().enumerate() {
        buffer[at..at + len].copy_from_slice(&out[index * STRIDE + HEADROOM..][..len]);
        starts.push(at);
        at += len;
    }
    // A flipped bit in the TCP part leaves the TCP checksum wrong.
    let corrupt = (mode & 4 != 0).then(|| {
        let index = usize::from(mode >> 3) % lens.len();
        let at = usize::from(u16::from_le_bytes([*s0, *s1])) % (lens[index] - ip) + ip;
        buffer[starts[index] + at] ^= 1 << (s2 & 7);
        (starts[index], lens[index], buffer[starts[index]..][..lens[index]].to_vec())
    });
    let mut coalescer = Coalescer::default();
    for (&start, &len) in starts.iter().zip(&lens) {
        coalescer.push(&mut buffer, start, len);
    }
    coalescer.finish(&mut buffer);
    if let Some((start, len, sent)) = corrupt {
        let write = coalescer
            .writes
            .iter()
            .find(|write| write.head.0 == start)
            .expect("a write of the corrupted segment");
        assert_eq!(write.head.1, len);
        assert_eq!(write.tails.0, write.tails.1, "nothing joins a corrupted segment");
        assert_eq!(VnetHdr::decode(&write.vnet), Some(VnetHdr::default()));
        assert_eq!(&buffer[start..][..len], sent, "a corrupted segment passes as it came");
        assert!(
            coalescer.tails.iter().all(|&(at, _)| at < start || at >= start + len),
            "a corrupted segment joins no write"
        );
        return;
    }
    let mut again = Vec::new();
    for write in &coalescer.writes {
        let hdr = VnetHdr::decode(&write.vnet).expect("a vnet header");
        let (start, len) = write.head;
        again.extend_from_slice(&buffer[start + usize::from(hdr.hdr_len)..start + len]);
        for &(start, len) in &coalescer.tails[write.tails.0..write.tails.1] {
            again.extend_from_slice(&buffer[start..start + len]);
        }
    }
    assert_eq!(again, payload);
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, data)) = data.split_first() else {
        return;
    };
    if which & 1 == 0 {
        raw(data);
    } else {
        structured(data);
    }
});
