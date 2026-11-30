//! Parses a YAML configuration document into the tree JSON has, writes the tree as JSON, and
//! reads that back to the same text.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(node) = ours_yaml::parse(text) else {
        return;
    };
    let mut json = String::new();
    ours_json::write_compact(&mut json, &node.value);
    let again = ours_json::parse(json.as_bytes()).expect("what was written parses");
    let mut second = String::new();
    ours_json::write_compact(&mut second, &again.value);
    assert_eq!(second, json);
});
