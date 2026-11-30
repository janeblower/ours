// Address vectors: each line of a file is an input and what one implementation makes of it.
// Tests include this file with `include!` (the old modules' tests did, before they moved here)
// and hand their implementation over as closures; `WIRE_BLESS=1` rewrites the file from what
// they answer instead of comparing.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    Ip(IpAddr),
    Domain(Vec<u8>),
    /// A layout's "no address" (TUIC): only its type byte, no port.
    None,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decoded {
    /// The address and how many bytes it took.
    Done(Target, usize),
    Incomplete,
    /// `unknown`, `empty` or `utf8`.
    Invalid(&'static str),
}

pub type Decode<'a> = &'a dyn Fn(&[u8]) -> Decoded;
/// The bytes, or the class of the refusal (`too-long`).
pub type Encode<'a> = &'a dyn Fn(&Target) -> Result<Vec<u8>, &'static str>;

/// Runs every line of `vectors/<name>` through `decode` or `encode` and compares the answers
/// with the file. A decoded input is also cut at every byte, and the answers for the cuts are
/// written after `|` as runs.
pub fn check(name: &str, decode: Option<Decode<'_>>, encode: Option<Encode<'_>>) {
    let path = vectors().join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let mut out = String::new();
    for line in text.lines() {
        let Some((input, _)) = line.split_once(" => ") else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        let answer = if let Some(hex) = input.strip_prefix("decode ") {
            let decode = decode.unwrap_or_else(|| panic!("{name}: no decoder for `{line}`"));
            let data = unhex(hex);
            let mut runs: Vec<(String, usize)> = Vec::new();
            for cut in 0..data.len() {
                let shown = show(&decode(&data[..cut]));
                match runs.last_mut() {
                    Some((last, count)) if *last == shown => *count += 1,
                    _ => runs.push((shown, 1)),
                }
            }
            let runs: Vec<String> = runs
                .into_iter()
                .map(|(shown, count)| format!("{shown}*{count}"))
                .collect();
            format!("{} | {}", show(&decode(&data)), runs.join(", "))
        } else if let Some(target) = input.strip_prefix("encode ") {
            let encode = encode.unwrap_or_else(|| panic!("{name}: no encoder for `{line}`"));
            match encode(&target_of(target)) {
                Ok(bytes) => hex(&bytes),
                Err(class) => format!("invalid {class}"),
            }
        } else {
            panic!("{name}: neither decode nor encode: `{line}`");
        };
        writeln!(out, "{input} => {answer}").unwrap();
    }
    if std::env::var_os("WIRE_BLESS").is_some() {
        std::fs::write(&path, out).unwrap();
        return;
    }
    for (number, (expected, got)) in text.lines().zip(out.lines()).enumerate() {
        assert_eq!(got, expected, "{name}:{}", number + 1);
    }
    assert_eq!(
        out.lines().count(),
        text.lines().count(),
        "{name}: line count"
    );
}

fn vectors() -> PathBuf {
    let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    loop {
        let candidate = dir.join("libs/wire/tests/vectors");
        if candidate.is_dir() {
            return candidate;
        }
        assert!(dir.pop(), "no libs/wire/tests/vectors above the crate");
    }
}

fn show(decoded: &Decoded) -> String {
    match decoded {
        Decoded::Done(target, used) => format!("{} {used}", show_target(target)),
        Decoded::Incomplete => "incomplete".into(),
        Decoded::Invalid(class) => format!("invalid {class}"),
    }
}

fn show_target(target: &Target) -> String {
    match &target.host {
        Host::Ip(ip) => format!("ip {ip} {}", target.port),
        Host::Domain(name) => format!("domain {} {}", hex(name), target.port),
        Host::None => "none".into(),
    }
}

fn target_of(text: &str) -> Target {
    if text == "none" {
        return Target {
            host: Host::None,
            port: 0,
        };
    }
    let fields: Vec<&str> = text.split(' ').collect();
    let port = fields[2].parse().expect("port");
    let host = match fields[0] {
        "ip" => Host::Ip(fields[1].parse().expect("ip")),
        "domain" => Host::Domain(unhex(fields[1])),
        other => panic!("unknown host kind `{other}`"),
    };
    Target { host, port }
}

/// Runs every line of `vectors/<name>` through `answer`, which gets what stands before ` => `,
/// and compares with the file, or rewrites it under `WIRE_BLESS=1`.
#[allow(
    dead_code,
    reason = "not every test that includes the harness has text vectors"
)]
pub fn check_text(name: &str, answer: &dyn Fn(&str) -> String) {
    let path = vectors().join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let mut out = String::new();
    for line in text.lines() {
        match line.split_once(" => ") {
            Some((input, _)) => writeln!(out, "{input} => {}", answer(input)).unwrap(),
            None => writeln!(out, "{line}").unwrap(),
        }
    }
    if std::env::var_os("WIRE_BLESS").is_some() {
        std::fs::write(&path, out).unwrap();
        return;
    }
    for (number, (expected, got)) in text.lines().zip(out.lines()).enumerate() {
        assert_eq!(got, expected, "{name}:{}", number + 1);
    }
    assert_eq!(
        out.lines().count(),
        text.lines().count(),
        "{name}: line count"
    );
}

/// The words of a text vector's input; a word in double quotes is what stands between them.
#[allow(
    dead_code,
    reason = "not every test that includes the harness has text vectors"
)]
pub fn words(input: &str) -> Vec<&str> {
    input
        .split(' ')
        .map(|word| {
            word.strip_prefix('"')
                .and_then(|word| word.strip_suffix('"'))
                .unwrap_or(word)
        })
        .collect()
}

/// What `answer` makes of `data`, then of `data` cut at every byte, as runs after `|`.
#[allow(
    dead_code,
    reason = "not every test that includes the harness has text vectors"
)]
pub fn with_cuts(data: &[u8], answer: &dyn Fn(&[u8]) -> String) -> String {
    let mut runs: Vec<(String, usize)> = Vec::new();
    for cut in 0..data.len() {
        let shown = answer(&data[..cut]);
        match runs.last_mut() {
            Some((last, count)) if *last == shown => *count += 1,
            _ => runs.push((shown, 1)),
        }
    }
    let runs: Vec<String> = runs
        .into_iter()
        .map(|(shown, count)| format!("{shown}*{count}"))
        .collect();
    format!("{} | {}", answer(data), runs.join(", "))
}

#[allow(
    dead_code,
    reason = "not every test that includes the harness has text vectors"
)]
pub fn unhex_text(text: &str) -> Vec<u8> {
    unhex(text)
}

#[allow(
    dead_code,
    reason = "not every test that includes the harness has text vectors"
)]
pub fn hex_text(bytes: &[u8]) -> String {
    hex(bytes)
}

/// An address as the lines write it: `ip <ip> <port>`, `domain <hex> <port>` or `none`.
#[allow(
    dead_code,
    reason = "not every test that includes the harness has text vectors"
)]
pub fn target_text(text: &str) -> Target {
    target_of(text)
}

#[allow(
    dead_code,
    reason = "not every test that includes the harness has text vectors"
)]
pub fn show_target_text(target: &Target) -> String {
    show_target(target)
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".into();
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// A fragment fed to a reassembler: `<ms> <session>.<packet> <index>/<count> <meta> <data>`.
#[allow(
    dead_code,
    reason = "not every test that includes the harness has fragment vectors"
)]
pub struct Step {
    pub at: std::time::Duration,
    pub session: u32,
    pub packet: u16,
    pub index: u8,
    pub count: u8,
    pub meta: String,
    pub data: Vec<u8>,
}

/// Feeds the steps of a `feed` line in turn and writes down what each gave back.
#[allow(
    dead_code,
    reason = "not every test that includes the harness has fragment vectors"
)]
pub fn feed(steps: &str, feed: &mut dyn FnMut(Step) -> Option<String>) -> String {
    let answers: Vec<String> = steps
        .split("; ")
        .map(|step| {
            let fields: Vec<&str> = step.split(' ').collect();
            let [at, id, place, meta, data] = fields[..] else {
                panic!("not a fragment: `{step}`");
            };
            let (session, packet) = id.split_once('.').expect("session.packet");
            let (index, count) = place.split_once('/').expect("index/count");
            let step = Step {
                at: std::time::Duration::from_millis(at.parse().expect("ms")),
                session: session.parse().expect("session"),
                packet: packet.parse().expect("packet"),
                index: index.parse().expect("index"),
                count: count.parse().expect("count"),
                meta: meta.into(),
                data: unhex(data),
            };
            feed(step).unwrap_or_else(|| "-".into())
        })
        .collect();
    answers.join("; ")
}

/// A packet a reassembler gave back, as `feed` lines write it.
#[allow(
    dead_code,
    reason = "not every test that includes the harness has fragment vectors"
)]
pub fn fragment(
    session: u32,
    packet: u16,
    index: u8,
    count: u8,
    meta: &str,
    data: &[u8],
) -> String {
    format!("{session}.{packet} {index}/{count} {meta} {}", hex(data))
}

/// The header size, data length and limit of a `split` line.
#[allow(
    dead_code,
    reason = "not every test that includes the harness has fragment vectors"
)]
pub fn split_args(text: &str) -> (usize, usize, usize) {
    let fields: Vec<usize> = text
        .split(' ')
        .map(|field| field.parse().expect("number"))
        .collect();
    let [header, length, limit] = fields[..] else {
        panic!("not `<header> <length> <limit>`: `{text}`");
    };
    (header, length, limit)
}

/// Fragments as `<index>/<count>:<length>`, a run of indexes with the same count and length
/// as `<first>-<last>/<count>:<length>`.
#[allow(
    dead_code,
    reason = "not every test that includes the harness has fragment vectors"
)]
pub fn pieces(pieces: &[(u8, u8, usize)]) -> String {
    let mut runs: Vec<(u8, u8, u8, usize)> = Vec::new();
    for &(index, count, length) in pieces {
        match runs.last_mut() {
            Some((_, last, run_count, run_length))
                if *run_count == count
                    && *run_length == length
                    && last.checked_add(1) == Some(index) =>
            {
                *last = index;
            }
            _ => runs.push((index, index, count, length)),
        }
    }
    let runs: Vec<String> = runs
        .into_iter()
        .map(|(first, last, count, length)| match first == last {
            true => format!("{first}/{count}:{length}"),
            false => format!("{first}-{last}/{count}:{length}"),
        })
        .collect();
    runs.join(", ")
}
