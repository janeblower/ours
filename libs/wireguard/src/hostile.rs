/// Feeds `parse` every prefix of a valid `frame`, the frame with each byte set to 0, 0xff and
/// its high bit flipped, and the frame with junk after it; a panic names the case.
pub fn hostile_inputs(frame: &[u8], mut parse: impl FnMut(&[u8])) {
    let mut cases: Vec<(String, Vec<u8>)> = (0..frame.len())
        .map(|length| {
            (
                format!("the first {length} bytes"),
                frame[..length].to_vec(),
            )
        })
        .collect();
    for at in 0..frame.len() {
        for value in [0, 0xff, frame[at] ^ 0x80] {
            let mut bytes = frame.to_vec();
            bytes[at] = value;
            cases.push((format!("byte {at} set to {value:#04x}"), bytes));
        }
    }
    cases.push(("junk after it".into(), [frame, &[0xff; 64]].concat()));
    for (case, bytes) in cases {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse(&bytes)));
        assert!(
            outcome.is_ok(),
            "{case} of a {}-byte frame panicked: {:02x?}",
            frame.len(),
            &bytes[..bytes.len().min(64)]
        );
    }
}
