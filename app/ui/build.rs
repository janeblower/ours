//! Builds the dashboard from `web/` with Bun and compresses its files with gzip: they are served as
//! they are to every browser.

use std::env;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::Command;

const ASSETS: [&str; 4] = ["index.html", "app.js", "style.css", "favicon.svg"];
const SOURCES: [&str; 7] = [
    "src",
    "public",
    "index.html",
    "package.json",
    "bun.lock",
    "vite.config.ts",
    "tsconfig.json",
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_DASHBOARD").is_none() {
        return;
    }
    let web = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("web");
    for source in SOURCES {
        println!("cargo:rerun-if-changed={}", web.join(source).display());
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let built = out.join("web");
    // Builds with other features or targets may run beside this one and share web/node_modules.
    let lock = fs::File::open(web.join("bun.lock")).unwrap();
    lock.lock().unwrap();
    let output = Command::new("bun")
        .args(["run", "build", "--outDir"])
        .arg(&built)
        .current_dir(&web)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "bun: {error}\nThe dashboard is built with Bun: install it from https://bun.sh, or build without the `dashboard` feature."
            )
        });
    assert!(
        output.status.success(),
        "the build of the dashboard failed\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for name in ASSETS {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder
            .write_all(&fs::read(built.join(name)).unwrap())
            .unwrap();
        fs::write(out.join(format!("{name}.gz")), encoder.finish().unwrap()).unwrap();
    }
}
