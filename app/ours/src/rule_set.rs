//! `rule-set` (`cmd/sing-box/cmd_rule_set_*.go` in sing-box 1.14.4): rule-set files compiled,
//! decompiled, converted and matched, as the rule-sets of a configuration read them.

use std::io::Read;
use std::path::Path;

use crate::cli::Flags;

pub fn run(args: &[String]) -> Result<(), String> {
    let (action, rest) = args.split_first().ok_or_else(|| {
        "rule-set: say what\nusage: ours rule-set compile|decompile|convert|match ...".to_string()
    })?;
    let flags = Flags::parse(
        rest,
        &[
            ("-o", "--output"),
            ("-t", "--type"),
            ("-f", "--format"),
            ("", "--category"),
        ],
        &[],
    )?;
    let only = |allowed: &[&str]| match ["--output", "--type", "--format", "--category"]
        .into_iter()
        .find(|flag| flags.has(flag) && !allowed.contains(flag))
    {
        Some(flag) => Err(format!("rule-set {action}: no {flag}")),
        None => Ok(()),
    };
    match action.as_str() {
        "compile" => {
            only(&["--output"])?;
            let [source] = flags.positional(1, "rule-set compile")? else {
                unreachable!()
            };
            let binary = files::compile(&read(source)?)?;
            write(&output(&flags, source, ".json", ".srs"), &binary)
        }
        "decompile" => {
            only(&["--output"])?;
            let [binary] = flags.positional(1, "rule-set decompile")? else {
                unreachable!()
            };
            let source = files::decompile(&read(binary)?)?;
            write(&output(&flags, binary, ".srs", ".json"), source.as_bytes())
        }
        "convert" => {
            only(&["--output", "--type", "--category"])?;
            let [source] = flags.positional(1, "rule-set convert")? else {
                unreachable!()
            };
            let category = flags.values("--category");
            match flags.value("--type") {
                Some("adguard") if category.is_empty() => {
                    let text = String::from_utf8(read(source)?)
                        .map_err(|_| format!("{source}: not UTF-8 text"))?;
                    let (binary, ignored, parsed) = files::convert_adguard(&text)?;
                    if ignored > 0 {
                        eprintln!("parsed rules: {parsed}/{}", parsed + ignored);
                    }
                    write(&output(&flags, source, ".txt", ".srs"), &binary)
                }
                Some("adguard") => Err("--category is for the dat type".to_string()),
                Some("dat") => {
                    if category.is_empty() {
                        return Err(
                            "rule-set convert -t dat: name the codes with --category".to_string()
                        );
                    }
                    let binary = files::convert_dat(&read(source)?, category)?;
                    let stem = source.strip_suffix(".dat").unwrap_or(source);
                    let default = format!("{stem}-{}.srs", category.join("-"));
                    write(flags.value("--output").unwrap_or(&default), &binary)
                }
                None => Err("source type is required: -t adguard or -t dat".to_string()),
                Some(other) => Err(format!(
                    "unsupported source type: {other}; available: adguard, dat"
                )),
            }
        }
        "match" => {
            only(&["--format", "--category"])?;
            let [path, target] = flags.positional(2, "rule-set match")? else {
                unreachable!()
            };
            let format = match flags.value("--format") {
                Some(format) => format,
                None => match Path::new(path)
                    .extension()
                    .and_then(|extension| extension.to_str())
                {
                    Some("srs") => "binary",
                    Some("dat") => "dat",
                    _ => "source",
                },
            };
            let extensions = Some(std::sync::Arc::clone(crate::modules::get().extensions()));
            for (index, rule) in files::matching(
                &read(path)?,
                format,
                flags.values("--category"),
                target,
                extensions,
            )? {
                println!("match rules.[{index}]: {rule}");
            }
            Ok(())
        }
        other => Err(format!(
            "rule-set: unknown action: {other}; available: compile, decompile, convert, match"
        )),
    }
}

/// The file at `path`, or standard input for `stdin`.
fn read(path: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    match path {
        "stdin" => std::io::stdin().read_to_end(&mut bytes).map(drop),
        _ => std::fs::File::open(path)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .map(drop),
    }
    .map_err(|error| format!("read {path}: {error}"))?;
    Ok(bytes)
}

/// `-o`, else the input with its extension `from` replaced by `to`, as sing-box names it.
fn output(flags: &Flags, input: &str, from: &str, to: &str) -> String {
    match flags.value("--output") {
        Some(output) => output.to_string(),
        None => format!("{}{to}", input.strip_suffix(from).unwrap_or(input)),
    }
}

/// Writes the whole file or, on an error, none of it.
fn write(path: &str, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|error| {
        let _ = std::fs::remove_file(path);
        format!("write {path}: {error}")
    })
}

#[cfg(all(feature = "rule-set-binary", feature = "rule-set-local"))]
use ours_mod_router::files;

/// What this build has instead of the conversions.
#[cfg(not(all(feature = "rule-set-binary", feature = "rule-set-local")))]
mod files {
    const MISSING: &str =
        "rule-set files are not built in (features `rule-set-binary` and `rule-set-local`)";

    pub fn compile(_: &[u8]) -> Result<Vec<u8>, String> {
        Err(MISSING.to_string())
    }

    pub fn decompile(_: &[u8]) -> Result<String, String> {
        Err(MISSING.to_string())
    }

    pub fn convert_adguard(_: &str) -> Result<(Vec<u8>, usize, usize), String> {
        Err(MISSING.to_string())
    }

    pub fn convert_dat(_: &[u8], _: &[String]) -> Result<Vec<u8>, String> {
        Err(MISSING.to_string())
    }

    pub fn matching(
        _: &[u8],
        _: &str,
        _: &[String],
        _: &str,
        _: Option<std::sync::Arc<ours_api::Extensions>>,
    ) -> Result<Vec<(usize, String)>, String> {
        Err(MISSING.to_string())
    }
}
