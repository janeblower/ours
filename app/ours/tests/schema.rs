//! The JSON Schema of the default build is the configuration format users write: any change to it
//! is a change to the format, so it is compared with the committed copy.
//!
//! After a deliberate change: `OURS_UPDATE_SCHEMA=1 cargo test -p ours --test integration schema::`.

use std::path::Path;
use std::process::Command;

#[test]
fn the_schema_is_the_committed_one() {
    let output = Command::new(env!("CARGO_BIN_EXE_ours"))
        .arg("schema")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let schema = String::from_utf8(output.stdout).unwrap();
    let committed = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/schema.json");
    if std::env::var_os("OURS_UPDATE_SCHEMA").is_some() {
        std::fs::write(&committed, &schema).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&committed).unwrap_or_default();
    if schema != expected {
        let line = schema
            .lines()
            .zip(expected.lines())
            .position(|(got, want)| got != want)
            .unwrap_or(schema.lines().count().min(expected.lines().count()))
            + 1;
        panic!(
            "the configuration format changed (first difference at line {line} of {}): if that is \
             meant, run `OURS_UPDATE_SCHEMA=1 cargo test -p ours --test integration schema::` and commit it",
            committed.display()
        );
    }
}
