//! Reads the `Accept-Encoding` of a dashboard request: gzip is sent only to a client that names it
//! (or `*`) and does not give it `q=0`, and a client that sends no header takes anything.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let accepts = ui::fuzz::accepts_gzip;
    assert!(accepts(None));
    let lower = text.to_ascii_lowercase();
    if !lower.contains("gzip") && !text.contains('*') {
        assert!(!accepts(Some(text)), "{text:?} names no coding gzip is");
    }
    assert!(accepts(Some("gzip")) && accepts(Some("*")));
    assert!(!accepts(Some("gzip;q=0")) && !accepts(Some("identity")));
    if !text.contains(',') {
        assert!(
            accepts(Some(&format!("{text}, gzip"))),
            "a listed gzip is taken after {text:?}"
        );
    }
});
