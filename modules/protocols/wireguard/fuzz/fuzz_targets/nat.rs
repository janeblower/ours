//! Runs packets a peer sent, each behind a 16-bit length so IPv4 and IPv6 fragments can follow
//! their first piece, through the endpoint's NAT in both directions. A packet whose IPv4 header
//! checksum was right is still right after a rewrite.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_mod_wireguard::nat::Nat;
use ours_wireguard::offload::{fold, sum};
use std::time::{Duration, Instant};

fn header_valid(packet: &[u8]) -> bool {
    let ihl = usize::from(packet.first().map_or(0, |b| b & 15)) * 4;
    packet.first().is_some_and(|b| b >> 4 == 4)
        && ihl >= 20
        && packet.len() >= ihl
        && fold(sum(&packet[..ihl], 0)) == 0xffff
}

fuzz_target!(|input: &[u8]| {
    let mut data = input;
    let nat = Nat::new(
        vec!["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()],
        Duration::from_secs(60),
    );
    nat.listen(false, 7000, 7001);
    nat.listen(true, 7000, 7001);
    let start = Instant::now();
    let mut step = 0;
    while let Some((length, rest)) = data.split_first_chunk::<2>() {
        let (packet, rest) =
            rest.split_at(usize::from(u16::from_be_bytes(*length)).min(rest.len()));
        data = rest;
        step += 1;
        let now = start + Duration::from_secs(step);
        let mut inbound = packet.to_vec();
        let was_valid = header_valid(&inbound);
        if nat.inbound(&mut inbound, now) && was_valid {
            assert!(header_valid(&inbound));
        }
        assert_eq!(inbound.len(), packet.len());
        let mut outbound = packet.to_vec();
        nat.outbound(&mut outbound, now);
        assert_eq!(outbound.len(), packet.len());
    }
    nat.expire(start + Duration::from_secs(step + 120));
});
