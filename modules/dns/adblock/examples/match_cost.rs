//! What lists cost: compile time, memory, and the time to decide a name.
//!
//! `cargo run --release -p ours-mod-adblock --example match_cost -- [list files...]`; without
//! files, 300 000 generated `||domain^` rules and a few hundred wildcard ones.

use std::sync::Arc;
use std::time::Instant;

use ours_mod_adblock::engine::{Active, Engine, Verdict};
use ours_mod_adblock::list::Compiled;
use ours_mod_adblock::syntax::Options;

/// The peak resident size so far.
fn peak() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|value| value.trim().trim_end_matches(" kB").parse::<u64>().ok())
        .unwrap_or(0)
        * 1024
}

fn resident() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    statm
        .split_whitespace()
        .nth(1)
        .and_then(|pages| pages.parse::<u64>().ok())
        .unwrap_or(0)
        * 4096
}

fn synthetic() -> Vec<u8> {
    let mut text = String::new();
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let tlds = ["com", "net", "org", "io", "ru", "de", "info", "xyz"];
    for index in 0..300_000u64 {
        let value = next();
        let tld = tlds[(value % tlds.len() as u64) as usize];
        if index % 3 == 0 {
            text.push_str(&format!(
                "||ads{:x}.track{}.{tld}^\n",
                value >> 20,
                value % 997
            ));
        } else {
            text.push_str(&format!("||{:x}-{}.{tld}^\n", value >> 24, index));
        }
    }
    for index in 0..300 {
        text.push_str(&format!("||metric{index}*.example^\n"));
    }
    text.into_bytes()
}

fn main() {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    let contents: Vec<(String, Vec<u8>)> = if paths.is_empty() {
        vec![("synthetic".into(), synthetic())]
    } else {
        paths
            .iter()
            .map(|path| {
                (
                    path.clone(),
                    std::fs::read(path).unwrap_or_else(|error| panic!("{path}: {error}")),
                )
            })
            .collect()
    };
    let before = resident();
    let peak_before = peak();
    let mut lists = Vec::new();
    let mut names = Vec::new();
    for (name, content) in &contents {
        let started = Instant::now();
        let compiled = Compiled::compile(content.clone(), false);
        let elapsed = started.elapsed();
        let mut written = Vec::new();
        compiled.write(&mut written).unwrap();
        let started = Instant::now();
        let read = Compiled::read(&written, false).unwrap();
        println!(
            "{name}: {} rules, {} skipped, heap {:.2} MiB, compiled in {:.0} ms, on disk {:.2} MiB, read back in {:.0} ms",
            compiled.rules,
            compiled.skipped,
            compiled.heap_bytes() as f64 / 1048576.0,
            elapsed.as_secs_f64() * 1000.0,
            written.len() as f64 / 1048576.0,
            started.elapsed().as_secs_f64() * 1000.0,
        );
        drop(read);
        for line in String::from_utf8_lossy(content).lines().step_by(97) {
            let domain = line.trim_start_matches("||").trim_end_matches('^').trim();
            if domain
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                && domain.contains('.')
            {
                names.push(domain.to_string());
                names.push(format!("www.{domain}"));
            }
        }
        lists.push(Active {
            name: name.as_str().into(),
            allow: false,
            compiled: Arc::new(compiled),
        });
    }
    let engine = Engine::new(Arc::new(Options::default()), lists);
    println!(
        "all lists: {} rules, heap {:.2} MiB, resident grew {:.2} MiB, peak grew {:.2} MiB (list text included)",
        engine.rules(),
        engine.heap_bytes() as f64 / 1048576.0,
        resident().saturating_sub(before) as f64 / 1048576.0,
        peak().saturating_sub(peak_before) as f64 / 1048576.0
    );
    for index in 0..names.len().max(1000) {
        names.push(format!("host{index}.example-cdn.com"));
    }
    let rounds = 5;
    let started = Instant::now();
    let mut blocked = 0;
    for _ in 0..rounds {
        for name in &names {
            if matches!(engine.verdict(name, 1, None, None), Verdict::Block(_)) {
                blocked += 1;
            }
        }
    }
    let per = started.elapsed().as_nanos() as f64 / (rounds * names.len()) as f64;
    println!(
        "{} names ({} blocked per round): {:.0} ns a name",
        names.len(),
        blocked / rounds,
        per
    );
}
