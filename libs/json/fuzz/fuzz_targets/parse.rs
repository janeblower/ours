//! Parses a configuration document and writes it back, compact and pretty: what was written must
//! parse and write again to the same text.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_json::{parse, to_string_pretty, write_compact};

fn compact(input: &[u8]) -> Option<String> {
    let node = parse(input).ok()?;
    let mut out = String::new();
    write_compact(&mut out, &node.value);
    Some(out)
}

fuzz_target!(|data: &[u8]| {
    let Ok(node) = parse(data) else {
        return;
    };
    let first = compact(data).expect("parsed once");
    assert_eq!(compact(first.as_bytes()).as_deref(), Some(first.as_str()));
    let pretty = to_string_pretty(&node.value);
    assert_eq!(compact(pretty.as_bytes()).as_deref(), Some(first.as_str()));
});
