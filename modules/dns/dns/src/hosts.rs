//! The `hosts` server (`dns/transport/hosts` in sing-box 1.14.4): addresses from hosts files,
//! read again when they change, and from the configuration.

use ours_api::lock;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use ours_api::BoxFuture;
use ours_dns_types::options::HostsDNSServerOptions;

use crate::message::{Message, RCODE_NAME_ERROR, TYPE_A, TYPE_AAAA};
use crate::{fakeip, response};

/// How long a file goes unchecked after it was looked at.
const RECHECK: Duration = Duration::from_secs(5);

pub struct Hosts {
    tag: String,
    files: Vec<File>,
    predefined: HashMap<String, Vec<IpAddr>>,
}

/// miekg's `CanonicalName`: lowercase, with the final dot.
pub(crate) fn canonical(name: &str) -> String {
    let mut name = name.to_ascii_lowercase();
    if !name.ends_with('.') {
        name.push('.');
    }
    name
}

impl Hosts {
    pub fn new(tag: &str, options: &HostsDNSServerOptions) -> Result<Hosts, String> {
        let files = if options.path.is_empty() {
            vec![File::new(PathBuf::from("/etc/hosts"))]
        } else {
            options
                .path
                .iter()
                .map(|path| File::new(PathBuf::from(ours_config::expand_env(path))))
                .collect()
        };
        let mut predefined: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for (name, addresses) in options.predefined.iter().flat_map(|map| &map.0) {
            predefined.insert(
                canonical(name),
                addresses
                    .iter()
                    .filter_map(|address| address.to_std())
                    .collect(),
            );
        }
        Ok(Hosts {
            tag: tag.to_string(),
            files,
            predefined,
        })
    }

    fn answer(&self, query: &Message) -> Message {
        let question = &query.questions[0];
        if question.qtype == TYPE_A || question.qtype == TYPE_AAAA {
            let name = canonical(&question.name.to_string());
            if let Some(addresses) = self.predefined.get(&name) {
                return response::addresses(query.id, question, addresses, fakeip::TTL);
            }
            for file in &self.files {
                let addresses = file.lookup(&name);
                if !addresses.is_empty() {
                    return response::addresses(query.id, question, &addresses, fakeip::TTL);
                }
            }
        }
        let mut response = Message {
            id: query.id,
            questions: vec![question.clone()],
            ..Message::default()
        };
        response.set_response(true);
        response.set_rcode(RCODE_NAME_ERROR);
        response
    }
}

impl crate::transport::Transport for Hosts {
    fn kind(&self) -> &'static str {
        "hosts"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(async move { Ok(self.answer(query)) })
    }
}

pub(crate) struct File {
    path: PathBuf,
    state: Mutex<FileState>,
}

#[derive(Default)]
struct FileState {
    by_name: HashMap<String, Vec<IpAddr>>,
    checked: Option<Instant>,
    modified: Option<SystemTime>,
    size: u64,
}

impl File {
    pub(crate) fn new(path: PathBuf) -> File {
        File {
            path,
            state: Mutex::new(FileState::default()),
        }
    }

    pub(crate) fn lookup(&self, name: &str) -> Vec<IpAddr> {
        let mut state = lock(&self.state);
        self.update(&mut state);
        state.by_name.get(name).cloned().unwrap_or_default()
    }

    fn update(&self, state: &mut FileState) {
        let now = Instant::now();
        if state.checked.is_some_and(|checked| now < checked + RECHECK) && !state.by_name.is_empty()
        {
            return;
        }
        let Ok(metadata) = std::fs::metadata(&self.path) else {
            return;
        };
        let modified = metadata.modified().ok();
        if state.modified == modified && state.size == metadata.len() && state.checked.is_some() {
            state.checked = Some(now);
            return;
        }
        let Ok(text) = std::fs::read(&self.path) else {
            return;
        };
        let by_name = parse(&String::from_utf8_lossy(&text));
        *state = FileState {
            by_name,
            checked: Some(now),
            modified,
            size: metadata.len(),
        };
    }
}

/// The addresses of each name in a hosts file.
fn parse(text: &str) -> HashMap<String, Vec<IpAddr>> {
    let mut by_name: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default();
        let mut fields = line.split_whitespace();
        let Some(Ok(address)) = fields.next().map(str::parse::<IpAddr>) else {
            continue;
        };
        for name in fields {
            by_name.entry(canonical(name)).or_default().push(address);
        }
    }
    by_name
}

/// Reads `text` as a hosts file: every name is canonical and has an address.
#[cfg(feature = "fuzzing")]
pub fn fuzz(text: &str) {
    for (name, addresses) in parse(text) {
        assert_eq!(canonical(&name), name);
        assert!(!addresses.is_empty() && !name.contains(char::is_whitespace));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Name, Question};

    #[test]
    fn files_and_predefined_entries_answer() {
        let path = std::env::temp_dir().join(format!("ours-dns-hosts-{}", std::process::id()));
        std::fs::write(&path, "# comment\n127.0.0.1 localhost Local.Example\n::1 localhost\n10.0.0.1 two.example # trailing\n").unwrap();
        let hosts = Hosts {
            tag: "hosts".into(),
            files: vec![File::new(path.clone())],
            predefined: HashMap::new(),
        };
        let ask = |name: &str, qtype| {
            hosts.answer(&Message::query(Question::new(
                Name::parse(name).unwrap(),
                qtype,
            )))
        };
        assert_eq!(
            ask("local.example", TYPE_A).addresses(),
            [IpAddr::from([127, 0, 0, 1])]
        );
        assert_eq!(
            ask("localhost.", TYPE_AAAA).addresses(),
            ["::1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            ask("two.example", TYPE_A).addresses(),
            [IpAddr::from([10, 0, 0, 1])]
        );
        assert_eq!(
            ask("two.example", TYPE_AAAA).rcode(),
            0,
            "known, but not of that family"
        );
        assert_eq!(ask("none.example", TYPE_A).rcode(), RCODE_NAME_ERROR);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_changed_file_is_read_again_and_a_missing_one_keeps_its_names() {
        let path =
            std::env::temp_dir().join(format!("ours-dns-hosts-changed-{}", std::process::id()));
        std::fs::write(&path, "10.0.0.1 a.example\n").unwrap();
        let file = File::new(path.clone());
        let due = || lock(&file.state).checked = Instant::now().checked_sub(RECHECK);
        assert_eq!(file.lookup("a.example."), [IpAddr::from([10, 0, 0, 1])]);
        std::fs::write(&path, "10.0.0.2 a.example\n10.0.0.3 b.example\n").unwrap();
        due();
        assert_eq!(file.lookup("a.example."), [IpAddr::from([10, 0, 0, 2])]);
        assert_eq!(file.lookup("b.example."), [IpAddr::from([10, 0, 0, 3])]);
        std::fs::remove_file(&path).unwrap();
        due();
        assert_eq!(file.lookup("a.example."), [IpAddr::from([10, 0, 0, 2])]);
    }

    #[test]
    fn environment_variables_expand() {
        assert_eq!(ours_config::expand_env("/a/$OURS_DNS_NOT_SET/b"), "/a//b");
        assert_eq!(ours_config::expand_env("plain"), "plain");
        let home = std::env::var("HOME").unwrap_or_default();
        assert_eq!(
            ours_config::expand_env("${HOME}/hosts"),
            format!("{home}/hosts")
        );
    }
}
