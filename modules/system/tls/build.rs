//! Embeds the bundled trust stores as DER: each root once, with the stores that hold it. Chrome's
//! roots are nearly all Mozilla's too, and PEM is a third larger than the DER it wraps.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use base64::Engine as _;

const STORES: [&str; 2] = ["mozilla", "chrome"];

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let mut roots: Vec<(Vec<u8>, u8)> = Vec::new();
    for (bit, store) in STORES.iter().enumerate() {
        let path = manifest.join("roots").join(format!("{store}.pem"));
        println!("cargo:rerun-if-changed={}", path.display());
        let pem = fs::read_to_string(&path).unwrap();
        let mut count = 0;
        for der in certificates(&pem) {
            count += 1;
            match roots.iter_mut().find(|(known, _)| *known == der) {
                Some((_, stores)) => *stores |= 1 << bit,
                None => roots.push((der, 1 << bit)),
            }
        }
        assert!(count > 0, "{} holds no certificate", path.display());
    }
    let mut blob = Vec::new();
    let mut table = String::from("&[\n");
    for (der, stores) in &roots {
        writeln!(table, "    ({}, {}, {stores}),", blob.len(), der.len()).unwrap();
        blob.extend_from_slice(der);
    }
    table.push(']');
    fs::write(out.join("roots.der"), blob).unwrap();
    fs::write(out.join("roots.rs"), table).unwrap();
}

fn certificates(pem: &str) -> Vec<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut found = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let body = &rest[start + BEGIN.len()..];
        let end = body.find(END).expect("an unterminated certificate");
        let text: String = body[..end].split_whitespace().collect();
        found.push(
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .unwrap(),
        );
        rest = &body[end + END.len()..];
    }
    found
}
