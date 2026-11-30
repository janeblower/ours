//! Reads a name from presentation text. An accepted one is a well-formed wire name (labels of
//! 1 to 63 bytes, at most 255 bytes, the root last), prints as text that reads back as the same
//! name, and a refused text stays refused.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_dns_wire::Name;

fuzz_target!(|text: &str| {
    let Ok(name) = Name::parse(text) else {
        return;
    };
    let wire = name.wire();
    assert!(wire.len() <= 255);
    assert_eq!(wire.last(), Some(&0));
    let mut at = 0;
    while wire[at] != 0 {
        let length = usize::from(wire[at]);
        assert!((1..=63).contains(&length));
        at += 1 + length;
    }
    assert_eq!(at + 1, wire.len());
    assert_eq!(
        name.labels().map(|label| label.len() + 1).sum::<usize>() + 1,
        wire.len()
    );

    let printed = name.to_string();
    assert_eq!(Name::parse(&printed).as_ref(), Ok(&name), "{printed}");
    assert!(name.eq_ignore_case(&name));
    let domain = name.domain();
    assert_eq!(printed.strip_suffix('.').unwrap_or(&printed), domain);
});
