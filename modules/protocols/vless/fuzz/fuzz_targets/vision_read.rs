//! Reads arbitrary bytes, after the user's UUID or not, as what a peer's Vision wrote, cut into
//! reads where the input says. It must not panic and must give back no more than it was given.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_mod_vless::Vision;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    uuid: u8,
    with_uuid: bool,
    sizes: Vec<u8>,
    stream: &'a [u8],
}

fuzz_target!(|input: Input| {
    let uuid = [input.uuid; 16];
    let mut wire = Vec::new();
    if input.with_uuid {
        wire.extend_from_slice(&uuid);
    }
    wire.extend_from_slice(input.stream);
    let mut vision = Vision::new(uuid);
    let mut out = Vec::new();
    let mut sizes = input.sizes.iter().cycle();
    let mut rest = &wire[..];
    while !rest.is_empty() && vision.is_unpadding() {
        let take = if input.sizes.is_empty() {
            rest.len()
        } else {
            1 + usize::from(*sizes.next().unwrap())
        };
        let (chunk, tail) = rest.split_at(take.min(rest.len()));
        rest = tail;
        match vision.read(chunk, &mut out) {
            Ok(false) => {}
            Ok(true) => assert!(vision.direct_read() && !vision.is_unpadding()),
            Err(_) => return,
        }
    }
    assert!(out.len() <= wire.len());
});
