//! Datagrams of a stranger opened by each obfuscation, before any authentication: nothing
//! panics. Then a packet sealed and opened again, its datagrams in order, comes back whole,
//! Gecko's chunks included.

#![no_main]

use std::net::SocketAddr;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_quinn_ext::obfs::{Gecko, Obfs, Salamander, XPlus};

const RECEIVE: usize = 2048;

#[derive(Arbitrary, Debug)]
struct Input {
    kind: u8,
    datagrams: Vec<(u8, Vec<u8>)>,
    packet: Vec<u8>,
}

fuzz_target!(|input: Input| {
    let obfs: Box<dyn Obfs> = match input.kind % 3 {
        0 => Box::new(Salamander::new("password")),
        1 => Box::new(XPlus::new("password")),
        _ => Box::new(Gecko::new("password", 0, 0).unwrap()),
    };
    let from = |source: u8| SocketAddr::from(([192, 0, 2, source % 4], 443));
    // As quinn receives, into a buffer larger than a datagram: Gecko puts a packet together there.
    let received = |datagram: &[u8]| {
        let mut buf = datagram.to_vec();
        buf.resize(datagram.len().max(RECEIVE), 0);
        buf
    };
    for (source, datagram) in input.datagrams.iter().take(64) {
        let _ = obfs.open(from(*source), &mut received(datagram), datagram.len());
    }

    // QUIC sends no empty packet, and an obfuscation may take an empty payload for none.
    let packet = &input.packet[..input.packet.len().min(1200)];
    if packet.is_empty() {
        return;
    }
    let mut sealed = Vec::new();
    obfs.seal(packet, &mut |datagram| {
        sealed.push(datagram.to_vec());
        Ok(())
    })
    .unwrap();
    let mut opened = Vec::new();
    for datagram in &sealed {
        let mut buf = received(datagram);
        if let Some(length) = obfs.open(from(200), &mut buf, datagram.len()) {
            opened.push(buf[..length].to_vec());
        }
    }
    assert_eq!(opened, [packet.to_vec()], "{} datagrams", sealed.len());
});
