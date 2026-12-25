//! The last queries in memory, and on disk when asked: appended in batches, not one write per
//! query.

use std::collections::VecDeque;
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::stats::Outcome;

/// A file grows to this, then starts over beside the previous one.
const FILE_LIMIT: u64 = 8 << 20;
/// Lines kept for the file before they are written anyway.
const PENDING: usize = 2000;

/// Why a query was not checked, the strongest reason first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// By the configuration.
    Off,
    Stopped,
    Paused,
    /// Off for the client.
    Client,
    /// The upstream or the rule has `skip_adblock`.
    Skipped,
}

impl Reason {
    pub fn name(self) -> &'static str {
        match self {
            Reason::Off => "off",
            Reason::Stopped => "stopped",
            Reason::Paused => "paused",
            Reason::Client => "client",
            Reason::Skipped => "skip_adblock",
        }
    }
}

pub struct Entry {
    /// Milliseconds since the epoch.
    pub time: u64,
    pub client: Box<str>,
    /// The configured client, or the inbound and user.
    pub who: Option<Box<str>>,
    pub name: Box<str>,
    pub qtype: u16,
    pub outcome: Outcome,
    pub rule: Option<Box<str>>,
    pub list: Option<Box<str>>,
    /// The CNAME target or address a blocked answer led to.
    pub target: Option<Box<str>>,
    pub upstream: Box<str>,
    pub micros: u64,
    pub cached: bool,
    pub reason: Option<Reason>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Entry>() == 136);

pub struct QueryLog {
    entries: VecDeque<Entry>,
    /// The number of the newest entry; those before it count down.
    last: u64,
    size: usize,
    file: Option<PathBuf>,
    pending: Vec<String>,
}

/// An address with its host part zeroed: the last byte of IPv4, all but /48 of IPv6.
pub fn anonymize(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            IpAddr::from([a, b, c, 0])
        }
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[6..].fill(0);
            IpAddr::from(octets)
        }
    }
}

pub fn json_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

impl Entry {
    fn json_line(&self) -> String {
        let mut line = format!("{{\"time\":{},\"client\":", self.time);
        json_string(&mut line, &self.client);
        let mut field = |key: &str, value: Option<&str>| {
            if let Some(value) = value {
                line.push_str(&format!(",\"{key}\":"));
                json_string(&mut line, value);
            }
        };
        field("who", self.who.as_deref());
        field("name", Some(&self.name));
        field("result", Some(self.outcome.name()));
        field("rule", self.rule.as_deref());
        field("list", self.list.as_deref());
        field("target", self.target.as_deref());
        field("upstream", Some(&self.upstream));
        line.push_str(&format!(
            ",\"qtype\":{},\"micros\":{},\"cached\":{}}}",
            self.qtype, self.micros, self.cached
        ));
        line
    }
}

impl QueryLog {
    /// Entries are numbered from `first` on.
    pub fn new(first: u64, size: usize, file: Option<PathBuf>) -> QueryLog {
        QueryLog {
            entries: VecDeque::new(),
            last: first,
            size,
            file,
            pending: Vec::new(),
        }
    }

    /// Takes new settings; what the file had pending is written to the old one first.
    pub fn configure(&mut self, size: usize, file: Option<PathBuf>) {
        if self.file != file {
            self.flush();
            self.file = file;
        }
        self.size = size;
        while self.entries.len() > size {
            self.entries.pop_front();
        }
    }

    pub fn push(&mut self, entry: Entry) {
        if self.file.is_some() {
            self.pending.push(entry.json_line());
            if self.pending.len() >= PENDING {
                self.flush();
            }
        }
        if self.size == 0 {
            return;
        }
        if self.entries.len() >= self.size {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
        self.last += 1;
    }

    /// Newest first, each with its number.
    pub fn entries(&self) -> impl Iterator<Item = (u64, &Entry)> {
        (0..=self.last).rev().zip(self.entries.iter().rev())
    }

    /// Forgets the entries, those on their way to the file and those in the files. The files are
    /// emptied, not removed: `log.file` may be a link or a device.
    pub fn clear(&mut self) -> Result<(), String> {
        self.entries.clear();
        self.pending.clear();
        let mut result = Ok(());
        for path in self
            .file
            .iter()
            .flat_map(|file| [file.clone(), previous(file)])
        {
            if let Err(error) = std::fs::File::options()
                .write(true)
                .truncate(true)
                .open(&path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                result = Err(format!("clear {}: {error}", path.display()));
            }
        }
        result
    }

    pub fn flush(&mut self) {
        let Some(path) = &self.file else { return };
        if self.pending.is_empty() {
            return;
        }
        if let Err(error) = append(path, &self.pending) {
            tracing::warn!("adblock: write query log {}: {error}", path.display());
        }
        self.pending.clear();
    }
}

/// Where a full file goes when the next one starts.
fn previous(path: &Path) -> PathBuf {
    path.with_extension("jsonl.1")
}

fn append(path: &Path, lines: &[String]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if std::fs::metadata(path).is_ok_and(|metadata| metadata.len() > FILE_LIMIT) {
        std::fs::rename(path, previous(path))?;
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .mode(0o600)
        .append(true)
        .open(path)?;
    let mut text = lines.join("\n");
    text.push('\n');
    file.write_all(text.as_bytes())
}
