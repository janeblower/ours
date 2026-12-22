//! Every complete configuration in the usage docs, the READMEs and `examples/` passes `check`,
//! and every one of them and of the fragments made of sections passes the JSON Schema editors
//! take.
//!
//! A ```` ```yaml ```` block with a top-level `inbounds:` or `outbounds:` is a complete
//! configuration; one that shows a section on its own is marked ```` ```yaml fragment ```` and
//! skipped by `check`, as are blocks without either key. Paths under `/etc/ours/` point to the
//! test certificates.

use std::path::{Path, PathBuf};
use std::process::Command;

struct Example {
    place: String,
    yaml: String,
    fragment: bool,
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
        if path.extension().is_some_and(|extension| extension == "md") {
            blocks(&path, root, out);
        }
    }
}

/// The configurations in the page at `path`.
fn blocks(path: &Path, root: &Path, out: &mut Vec<Example>) {
    let text = std::fs::read_to_string(path).unwrap();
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
        if yaml && (complete || fragment) {
            let place = format!(
                "{}:{}",
                path.strip_prefix(root).unwrap().display(),
                number + 1
            );
            out.push(Example {
                place,
                yaml: body.join("\n") + "\n",
                fragment,
            });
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
        found.retain(|example| !example.fragment);
        assert!(
            found.len() - before >= 40,
            "found only {} complete examples in {language}",
            found.len() - before
        );
    }

    for readme in ["README.md", "README.ru.md"] {
        let before = found.len();
        blocks(&root.join(readme), &root, &mut found);
        assert!(
            found.len() > before,
            "no quick start configuration in {readme}"
        );
    }

    for name in ["socks-client.yaml", "socks-server.yaml", "web-only.yaml"] {
        let place = format!("examples/{name}");
        let yaml = std::fs::read_to_string(root.join(&place)).unwrap();
        found.push(Example {
            place,
            yaml,
            fragment: false,
        });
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

#[test]
fn every_example_passes_the_schema() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let schema = std::fs::read(root.join("app/ours/tests/schema.json")).unwrap();
    let schema = ours_json::parse(&schema).unwrap().value;
    let defs = member(&schema, "$defs").unwrap();
    let sections = member(&schema, "properties").unwrap();
    let mut found = Vec::new();
    for language in ["docs/usage", "docs/ru/usage"] {
        examples(&root.join(language), &root, &mut found);
    }
    let mut checked = 0;
    let mut failures = Vec::new();
    for example in &found {
        let document = match ours_yaml::parse(&example.yaml) {
            Ok(document) => document.value,
            Err(_) if example.fragment => continue,
            Err(error) => panic!("{}: {error}", example.place),
        };
        // A fragment that shows a block on its own, not sections, has no place in the schema.
        if example.fragment
            && !matches!(&document, ours_json::Value::Object(members)
                if members.iter().all(|section| member(sections, &section.key).is_some()))
        {
            continue;
        }
        checked += 1;
        if let Err(error) = conforms(defs, &schema, &document, "") {
            failures.push(format!("{}: {error}", example.place));
        }
    }
    assert!(checked >= 100, "checked only {checked} examples");
    assert!(
        failures.is_empty(),
        "{} of {checked} examples fail the schema:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn member<'a>(value: &'a ours_json::Value, key: &str) -> Option<&'a ours_json::Value> {
    match value {
        ours_json::Value::Object(members) => members
            .iter()
            .find(|member| member.key == key)
            .map(|member| &member.value.value),
        _ => None,
    }
}

/// The part of JSON Schema the generated schema uses: `$ref`, `anyOf`/`oneOf`, `type`,
/// `properties`, `additionalProperties` and `items`.
fn conforms(
    defs: &ours_json::Value,
    schema: &ours_json::Value,
    value: &ours_json::Value,
    at: &str,
) -> Result<(), String> {
    use ours_json::Value;
    if let Some(Value::String(target)) = member(schema, "$ref") {
        let name = target.strip_prefix("#/$defs/").unwrap();
        return conforms(defs, member(defs, name).unwrap(), value, at);
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(Value::Array(choices)) = member(schema, key) {
            let errors: Vec<String> = choices
                .iter()
                .filter_map(|choice| conforms(defs, &choice.value, value, at).err())
                .collect();
            if errors.len() == choices.len() {
                return Err(errors.join("; "));
            }
        }
    }
    if let Some(types) = member(schema, "type") {
        let kind = match value {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "integer",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        };
        let allowed = match types {
            Value::String(one) => one == kind,
            Value::Array(many) => many
                .iter()
                .any(|one| matches!(&one.value, Value::String(one) if one == kind)),
            _ => true,
        };
        if !allowed {
            return Err(format!("{at}: a {kind} is not allowed here"));
        }
    }
    match value {
        Value::Object(members) => {
            for entry in members {
                let path = format!("{at}/{}", entry.key);
                match member(schema, "properties").and_then(|known| member(known, &entry.key)) {
                    Some(part) => conforms(defs, part, &entry.value.value, &path)?,
                    None => match member(schema, "additionalProperties") {
                        Some(Value::Bool(false)) => {
                            return Err(format!("{at}: `{}` is not allowed", entry.key));
                        }
                        Some(part) => conforms(defs, part, &entry.value.value, &path)?,
                        None => {}
                    },
                }
            }
        }
        Value::Array(items) => {
            if let Some(part) = member(schema, "items") {
                for (index, item) in items.iter().enumerate() {
                    conforms(defs, part, &item.value, &format!("{at}/{index}"))?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}
