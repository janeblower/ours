//! Sniffs a flow of packets, each behind a 16-bit length, with each packet sniffer alone and with
//! all together, so the QUIC sniffer reassembles ClientHello parts across packets.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_sniff::{PACKET_DEFAULT, PacketState, Sniffed};

fn flow(mut data: &[u8]) -> Vec<&[u8]> {
    let mut packets = Vec::new();
    while let Some((length, rest)) = data.split_first_chunk::<2>() {
        let (packet, rest) =
            rest.split_at(usize::from(u16::from_be_bytes(*length)).min(rest.len()));
        packets.push(packet);
        data = rest;
    }
    packets
}

fuzz_target!(|data: &[u8]| {
    let packets = flow(data);
    let all = [PACKET_DEFAULT];
    let each: Vec<[ours_sniff::Sniffer; 1]> = PACKET_DEFAULT.iter().map(|s| [*s]).collect();
    for sniffers in all.into_iter().chain(each.iter().map(|s| s.as_slice())) {
        let mut state = PacketState::default();
        let mut sniffed = Sniffed::default();
        for packet in &packets {
            if ours_sniff::packet(packet, sniffers, &mut state, &mut sniffed).is_ok() {
                break;
            }
        }
    }
});
