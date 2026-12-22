//! The fragment vectors Hysteria, Hysteria 2 and TUIC pinned before their reassembly moved here.

#[allow(dead_code, reason = "only the text vectors are read here")]
#[path = "vectors/harness.rs"]
mod harness;

use std::time::Instant;

use ours_wire::frag::{self, Defragger, Fragment, Variant};

/// What a protocol keys its packets by: Hysteria 2 has a reassembler per session.
type Key = fn(&harness::Step) -> (u32, u16);

fn check(name: &str, variant: Variant, key: Key) {
    let start = Instant::now();
    harness::check_text(name, &|input| {
        if let Some(steps) = input.strip_prefix("feed ") {
            let mut defragger = Defragger::new(variant);
            harness::feed(steps, &mut |step| {
                if step.count <= 1 {
                    return Some(harness::fragment(
                        step.session,
                        step.packet,
                        step.index,
                        step.count,
                        &step.meta,
                        &step.data,
                    ));
                }
                let (meta, data) = defragger.feed(
                    start + step.at,
                    key(&step),
                    Fragment {
                        index: step.index,
                        count: step.count,
                        meta: step.meta,
                        data: step.data,
                    },
                )?;
                Some(harness::fragment(
                    step.session,
                    step.packet,
                    0,
                    1,
                    &meta,
                    &data,
                ))
            })
        } else if let Some(args) = input.strip_prefix("split ") {
            let (header, length, limit) = harness::split_args(args);
            let data: Vec<u8> = (0..length).map(|at| at as u8).collect();
            let Some(pieces) = frag::pieces(&data, header, limit) else {
                return "whole".into();
            };
            let pieces: Vec<(u8, u8, usize)> = pieces
                .map(|piece| (piece.index, piece.count, piece.data.len()))
                .collect();
            harness::pieces(&pieces)
        } else {
            panic!("neither feed nor split: `{input}`")
        }
    });
}

#[test]
fn hysteria() {
    check("frag-hysteria.txt", frag::HYSTERIA, |step| {
        (step.session, step.packet)
    });
}

/// sing-quic's `udpDefragger` takes the address of fragment 0, not of the one that completes.
#[test]
fn hysteria_takes_the_address_of_the_first_fragment() {
    let mut defragger = Defragger::new(frag::HYSTERIA);
    let now = Instant::now();
    let fragment = |index, meta| Fragment {
        index,
        count: 2,
        meta,
        data: vec![index],
    };
    assert!(defragger.feed(now, 7u16, fragment(0, "first")).is_none());
    let (meta, _) = defragger.feed(now, 7, fragment(1, "last")).unwrap();
    assert_eq!(meta, "first");
}

#[test]
fn hysteria2() {
    check("frag-hysteria2.txt", frag::HYSTERIA2, |step| {
        (0, step.packet)
    });
}

#[test]
fn tuic() {
    check("frag-tuic.txt", frag::TUIC, |step| {
        (step.session, step.packet)
    });
}

/// The pieces put back together are the packet, whatever the limit.
#[test]
fn pieces_cover_the_packet() {
    let data: Vec<u8> = (0..3000u32).map(|at| at as u8).collect();
    for limit in [100, 1200, 1216] {
        let pieces: Vec<_> = frag::pieces(&data, 16, limit).unwrap().collect();
        let joined: Vec<u8> = pieces
            .iter()
            .flat_map(|piece| piece.data)
            .copied()
            .collect();
        assert_eq!(joined, data, "limit {limit}");
        assert!(
            pieces.iter().all(|piece| piece.data.len() <= limit - 16),
            "limit {limit}"
        );
    }
}

/// A packet that takes more pieces than a byte counts is not cut: a wrapped count would make a
/// set that never completes.
#[test]
fn pieces_refuse_a_count_past_a_byte() {
    let data = vec![0; 3000];
    assert!(frag::pieces(&data, 16, 17).is_none());
    assert_eq!(frag::pieces(&data, 16, 16 + 12).unwrap().count(), 250);
    assert!(frag::pieces(&data, 16, 16 + 11).is_none());
}

/// A peer that starts packets and never ends them costs the oldest of them, and a packet it
/// then sends whole still goes through.
#[test]
fn packets_never_ended_are_bounded() {
    let mut defragger = Defragger::new(frag::HYSTERIA2);
    let now = Instant::now();
    let first = |count, size| Fragment {
        index: 0,
        count,
        meta: (),
        data: vec![0; size],
    };
    for packet in 0..=u16::MAX {
        assert!(defragger.feed(now, packet, first(255, 8)).is_none());
        let (packets, _) = defragger.waiting();
        assert!(
            packets <= frag::MAX_PACKETS,
            "{packets} packets at {packet}"
        );
    }
    for packet in 0..4096u16 {
        assert!(defragger.feed(now, packet, first(2, 1200)).is_none());
        let (_, held) = defragger.waiting();
        assert!(held <= frag::MAX_HELD, "{held} bytes held at {packet}");
    }
    let last = Fragment {
        index: 1,
        count: 2,
        meta: (),
        data: vec![1; 1200],
    };
    let (_, data) = defragger
        .feed(now, 4095, last)
        .expect("the newest packet completes");
    assert_eq!(data.len(), 2400);
}
