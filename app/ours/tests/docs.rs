//! Every complete configuration in the usage docs and `examples/` passes `check`.
//!
//! A ```` ```yaml ```` block with a top-level `inbounds:` or `outbounds:` is a complete
//! configuration; one that shows a section on its own is marked ```` ```yaml fragment ```` and
//! skipped, as are blocks without either key. Paths under `/etc/ours/` point to the test
//! certificates.

use std::path::{Path, PathBuf};
use std::process::Command;

struct Example {
    place: String,
    yaml: String,
}

fn pages(dir: &Path, base: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            pages(&path, base, out);
        } else if path.extension().is_some_and(|extension| extension == "md") {
            out.push(path.strip_prefix(base).unwrap().to_path_buf());
        }
    }
}

fn examples(dir: &Path, root: &Path, out: &mut Vec<Example>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            examples(&path, root, out);
            continue;
        }
        if path.extension().is_none_or(|extension| extension != "md") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines = text.lines().enumerate();
        while let Some((number, line)) = lines.next() {
            let Some(info) = line.strip_prefix("```") else {
                continue;
            };
            let mut words = info.split_whitespace();
            let yaml = matches!(words.next(), Some("yaml" | "yml"));
            let fragment = words.any(|word| word == "fragment");
            let body: Vec<&str> = lines
                .by_ref()
                .map(|(_, line)| line)
                .take_while(|line| !line.starts_with("```"))
                .collect();
            let complete = body
                .iter()
                .any(|line| line.starts_with("inbounds:") || line.starts_with("outbounds:"));
            if yaml && complete && !fragment {
                let place = format!(
                    "{}:{}",
                    path.strip_prefix(root).unwrap().display(),
                    number + 1
                );
                out.push(Example {
                    place,
                    yaml: body.join("\n") + "\n",
                });
            }
        }
    }
}

#[test]
fn every_complete_example_passes_check() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let mut found = Vec::new();
    for language in ["docs/usage", "docs/ru/usage"] {
        let before = found.len();
        examples(&root.join(language), &root, &mut found);
        assert!(
            found.len() - before >= 40,
            "found only {} complete examples in {language}",
            found.len() - before
        );
    }

    for name in ["client.yaml", "server.yaml", "router.yaml"] {
        let place = format!("examples/{name}");
        let yaml = std::fs::read_to_string(root.join(&place)).unwrap();
        found.push(Example { place, yaml });
    }

    let dir = std::env::temp_dir().join(format!("ours-docs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let certificates = root.join("tests/e2e/scenarios/trojan");
    for (from, to) in [
        ("server.pem", "cert.pem"),
        ("server.key", "key.pem"),
        ("ca.pem", "ca.pem"),
    ] {
        std::fs::copy(certificates.join(from), dir.join(to)).unwrap();
    }
    let etc = format!("{}/", dir.display());

    let mut failures = Vec::new();
    for (index, example) in found.iter().enumerate() {
        let path = dir.join(format!("example-{index}.yaml"));
        std::fs::write(&path, example.yaml.replace("/etc/ours/", &etc)).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_ours"))
            .args(["check", "-c"])
            .arg(&path)
            .output()
            .unwrap();
        if !output.status.success() {
            let error = String::from_utf8_lossy(&output.stderr)
                .replace(&path.display().to_string(), "<example>");
            failures.push(format!("{}: {}", example.place, error.trim()));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        failures.is_empty(),
        "{} of {} examples fail `ours check`:\n{}",
        failures.len(),
        found.len(),
        failures.join("\n")
    );
}

#[test]
fn both_languages_have_the_same_pages() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let [mut english, mut russian] = [Vec::new(), Vec::new()];
    pages(
        &root.join("docs/usage"),
        &root.join("docs/usage"),
        &mut english,
    );
    pages(
        &root.join("docs/ru/usage"),
        &root.join("docs/ru/usage"),
        &mut russian,
    );
    english.sort();
    russian.sort();
    let only = |a: &[PathBuf], b: &[PathBuf]| {
        a.iter()
            .filter(|page| !b.contains(page))
            .map(|page| page.display().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        english,
        russian,
        "only in docs/usage: {:?}; only in docs/ru/usage: {:?}",
        only(&english, &russian),
        only(&russian, &english)
    );
}
