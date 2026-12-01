//! Compresses the dashboard's files with gzip: they are served as they are to every browser.

use std::env;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;

const ASSETS: [&str; 6] = [
    "index.html",
    "i18n.js",
    "app.js",
    "adblock.js",
    "style.css",
    "favicon.svg",
];

fn main() {
    if env::var_os("CARGO_FEATURE_DASHBOARD").is_none() {
        return;
    }
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    for name in ASSETS {
        let path = manifest.join("assets").join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(&fs::read(&path).unwrap()).unwrap();
        fs::write(out.join(format!("{name}.gz")), encoder.finish().unwrap()).unwrap();
    }
}
