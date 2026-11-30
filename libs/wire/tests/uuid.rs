//! The UUID vectors VLESS and TUIC pinned before their parsers moved here.

#[allow(dead_code, reason = "only the text vectors are read here")]
#[path = "vectors/harness.rs"]
mod harness;

use ours_wire::uuid;

fn answer(input: &str) -> String {
    if let Some(text) = input.strip_prefix("parse ") {
        let text = if text == "-" { "" } else { text };
        match uuid::parse(text) {
            Some(uuid) => uuid.iter().map(|byte| format!("{byte:02x}")).collect(),
            None => "invalid".into(),
        }
    } else if let Some(hex) = input.strip_prefix("format ") {
        let bytes = harness::unhex_text(hex);
        uuid::format(&bytes.try_into().expect("16 bytes"))
    } else {
        panic!("neither parse nor format: `{input}`")
    }
}

#[test]
fn vless() {
    harness::check_text("uuid-vless.txt", &answer);
}

#[test]
fn tuic() {
    harness::check_text("uuid-tuic.txt", &answer);
}
