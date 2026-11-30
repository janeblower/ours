//! Generates the table of every module of the workspace from the `MODULE` constants in its
//! sources and in the Admin API's, so the error for a type left out of the build names its module without a list kept
//! by hand. The binary's tests check the table against the modules it lists. It also records the
//! commit and date of the build, which `version` and the log name.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest.ancestors().nth(2).unwrap().to_path_buf();
    let mut files = Vec::new();
    for dir in [root.join("modules"), root.join("app/ui/src")] {
        println!("cargo:rerun-if-changed={}", dir.display());
        collect(&dir, &mut files);
    }
    // Relative to the checkout: its own path may have a `src` in it.
    files.retain(|file| {
        file.strip_prefix(&root)
            .unwrap()
            .components()
            .any(|part| part.as_os_str() == "src")
    });
    files.sort();
    let mut modules = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).unwrap();
        let text = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        modules.extend(
            descriptions(text)
                .into_iter()
                .map(|module| (module, file.clone())),
        );
    }

    let mut out = String::from("&[\n");
    for ((name, provides), file) in &modules {
        let provides: Vec<String> = provides
            .iter()
            .map(|(point, key)| format!("({point:?}, {key:?})"))
            .collect();
        writeln!(
            out,
            "    Known {{ module: {name:?}, provides: &[{}] }}, // {}",
            provides.join(", "),
            file.strip_prefix(&root).unwrap().display()
        )
        .unwrap();
    }
    out.push(']');
    let uses = uses(&modules);
    let features: Vec<String> = features(&fs::read_to_string(manifest.join("Cargo.toml")).unwrap());
    let enabled: Vec<&String> = features
        .iter()
        .filter(|feature| {
            env::var_os(format!(
                "CARGO_FEATURE_{}",
                feature.to_uppercase().replace('-', "_")
            ))
            .is_some()
        })
        .collect();
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out_dir.join("known.rs"), out).unwrap();
    fs::write(out_dir.join("features.rs"), format!("{features:?}")).unwrap();
    fs::write(out_dir.join("enabled.rs"), format!("{enabled:?}")).unwrap();
    fs::write(out_dir.join("uses.rs"), uses).unwrap();
    build_info(&root);
}

/// `OURS_COMMIT` (the abbreviated hash, `-dirty` with uncommitted changes, `unknown` outside a git
/// checkout), `OURS_BUILD_DATE` (UTC; `SOURCE_DATE_EPOCH` when set, for a reproducible build),
/// `OURS_TARGET` and `OURS_PROFILE`.
fn build_info(root: &Path) {
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .arg("-C")
            .arg(root)
            .arg("--no-optional-locks")
            .args(args)
            .output()
            .ok()?;
        let text = String::from_utf8(output.stdout).ok()?;
        output.status.success().then(|| text.trim().to_string())
    };
    let commit = match git(&["rev-parse", "--short=12", "HEAD"]) {
        Some(hash) if !hash.is_empty() => {
            let dirty = git(&["status", "--porcelain", "--untracked-files=no"])
                .is_some_and(|status| !status.is_empty());
            if dirty { format!("{hash}-dirty") } else { hash }
        }
        _ => "unknown".to_string(),
    };
    // A commit, a checkout or `git add` moves one of these; an edit of the sources reruns this
    // through the directories below.
    let mut watched = vec![
        "HEAD".to_string(),
        "index".to_string(),
        "packed-refs".to_string(),
    ];
    watched.extend(git(&["symbolic-ref", "-q", "HEAD"]));
    for path in watched {
        if let Some(path) = git(&["rev-parse", "--git-path", &path]) {
            println!("cargo:rerun-if-changed={}", root.join(path).display());
        }
    }
    for dir in ["crates", "libs", "app/ours/src"] {
        println!("cargo:rerun-if-changed={}", root.join(dir).display());
    }
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let seconds = env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|epoch| epoch.parse().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs())
        });
    println!("cargo:rustc-env=OURS_COMMIT={commit}");
    println!("cargo:rustc-env=OURS_BUILD_DATE={}", date(seconds));
    println!(
        "cargo:rustc-env=OURS_TARGET={}",
        env::var("TARGET").unwrap()
    );
    println!(
        "cargo:rustc-env=OURS_PROFILE={}",
        env::var("PROFILE").unwrap()
    );
}

/// `YYYY-MM-DD` of a Unix time, by Howard Hinnant's `civil_from_days`.
fn date(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// For each module, the modules of the other crates its crate depends on, and whether that
/// dependency is optional: `&[(module, &[(used, optional)])]`.
fn uses(modules: &[(Description, PathBuf)]) -> String {
    let manifest_of = |file: &Path| {
        file.ancestors()
            .map(|dir| dir.join("Cargo.toml"))
            .find(|path| path.exists())
            .unwrap()
    };
    let crate_of = |file: &Path| package_name(&fs::read_to_string(manifest_of(file)).unwrap());
    let mut out = String::from("&[\n");
    for ((name, _), file) in modules {
        let own = crate_of(file);
        let mut used = Vec::new();
        for (dependency, optional) in dependencies(&fs::read_to_string(manifest_of(file)).unwrap())
        {
            if dependency == own {
                continue;
            }
            for ((other, _), _) in modules
                .iter()
                .filter(|(_, other)| crate_of(other) == dependency)
            {
                used.push(format!("({other:?}, {optional})"));
            }
        }
        writeln!(out, "    ({name:?}, &[{}]),", used.join(", ")).unwrap();
    }
    out.push(']');
    out
}

fn package_name(manifest: &str) -> String {
    let package = manifest.split("[package]").nth(1).unwrap();
    string_after(package, "name =").unwrap()
}

/// The `[dependencies]` of a manifest, by name, with whether each is optional.
fn dependencies(manifest: &str) -> Vec<(String, bool)> {
    let section = manifest
        .split("\n[dependencies]\n")
        .nth(1)
        .unwrap_or_default();
    let section = section.split("\n[").next().unwrap_or_default();
    section
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let name = line.split(['.', '=', ' ']).next()?;
            Some((name.to_string(), line.contains("optional = true")))
        })
        .collect()
}

fn collect(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            if name != "tests" && name != "target" && name != "benches" && name != "examples" {
                collect(&path, files);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

type Description = (String, Vec<(String, String)>);

/// The modules a source file describes: `const NAME: ours_api::Module = ours_api::Module { .. }`, with
/// their names and what they provide, as `Provide::slot` gives it.
fn descriptions(text: &str) -> Vec<Description> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = find_head(rest) {
        let body_start = at + rest[at..].find('{').unwrap();
        let body = braced(&rest[body_start..]);
        let name = string_after(body, "name:")
            .unwrap_or_else(|| panic!("a module without a literal name: {body}"));
        let mut provides = Vec::new();
        let mut items = body;
        while let Some(at) = items.find("Provide::") {
            items = &items[at + "Provide::".len()..];
            let variant: String = items.chars().take_while(|c| c.is_alphanumeric()).collect();
            let after = &items[variant.len()..];
            let slot = match variant.as_str() {
                "Inbound" => Some((
                    "inbounds".into(),
                    string_after(after, "key:").expect("an inbound key"),
                )),
                "Outbound" => Some((
                    "outbounds".into(),
                    string_after(after, "key:").expect("an outbound key"),
                )),
                "Endpoint" => Some((
                    "endpoints".into(),
                    string_after(after, "key:").expect("an endpoint key"),
                )),
                "RuleSets" => Some(("rule_sets".into(), String::new())),
                "Rules" => Some(("rules".into(), String::new())),
                "Dns" => Some(("dns".into(), String::new())),
                "Dispatcher" => Some(("dispatcher".into(), String::new())),
                "Point" => Some((
                    "points".into(),
                    string_after(after, "(").expect("a literal point"),
                )),
                "Extension" => Some((
                    string_after(after, "point:").expect("a literal point"),
                    string_after(after, "key:").expect("a literal key"),
                )),
                "Block" => Some((
                    string_after(after, "block:").expect("a literal block"),
                    string_after(after, "key:").expect("a literal key"),
                )),
                "Section" => Some((
                    "sections".into(),
                    string_after(after, "key:").expect("a literal section"),
                )),
                "RuleSet" => Some((
                    "rule_sets".into(),
                    string_after(after, "key:").expect("a literal source"),
                )),
                "Condition" => Some((
                    "conditions".into(),
                    string_after(after, "key:").expect("a literal condition"),
                )),
                "Schema" => Some((
                    "schemas".into(),
                    string_after(after, "name:").expect("a literal name"),
                )),
                "Unit" | "Blocks" | "Source" | "Check" => None,
                other => panic!("unknown `Provide::{other}` in module `{name}`"),
            };
            provides.extend(slot);
        }
        found.push((name, provides));
        rest = &rest[body_start + body.len()..];
    }
    found
}

fn find_head(text: &str) -> Option<usize> {
    let mut offset = 0;
    while let Some(at) = text[offset..].find("const ") {
        let start = offset + at;
        let line_end = text[start..]
            .find('\n')
            .map_or(text.len(), |end| start + end);
        let line = &text[start..line_end];
        if line.contains(": ours_api::Module =") || line.contains(": Module =") {
            return Some(start);
        }
        offset = start + "const ".len();
    }
    None
}

/// `text` from its first `{` to the matching `}`.
fn braced(text: &str) -> &str {
    let mut depth = 0;
    for (index, c) in text.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &text[..=index];
                }
            }
            _ => {}
        }
    }
    panic!("an unclosed module description")
}

/// The string literal right after `marker`.
fn string_after(text: &str, marker: &str) -> Option<String> {
    let after = text[text.find(marker)? + marker.len()..].trim_start();
    let after = after.strip_prefix('"')?;
    Some(after[..after.find('"')?].to_string())
}

/// The features `[features]` of the binary's manifest declares.
fn features(manifest: &str) -> Vec<String> {
    let section = manifest.split("\n[features]\n").nth(1).unwrap_or_default();
    let section = section.split("\n[").next().unwrap_or_default();
    section
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name.trim()))
        .filter(|name| !name.is_empty() && !name.starts_with('#'))
        .map(str::to_string)
        .collect()
}
