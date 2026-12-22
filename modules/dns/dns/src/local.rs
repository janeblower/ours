//! The `local` server (`dns/transport/local` in sing-box 1.14.4, as on Linux without
//! systemd-resolved): the name servers of `/etc/resolv.conf`, asked in turn as its options say,
//! the file read again when it changes. Before them, `/etc/hosts` and the `neighbor_domain`
//! hosts answer A and AAAA, and the link-local zones go to mDNS.

use ours_api::lock;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use ours_api::{BoxFuture, Outbounds};
use ours_dns_types::options::LocalDNSServerOptions;

use crate::dialer::Dialer;
use crate::hosts::{File, canonical};
use crate::mdns::{Mdns, is_local_domain};
use crate::message::{Message, Record, TYPE_A, TYPE_AAAA};
use crate::transport::{Tcp, Udp};

const RESOLV_CONF: &str = "/etc/resolv.conf";
const HOSTS: &str = "/etc/hosts";
/// How long the file goes unchecked after it was looked at.
const RECHECK: Duration = Duration::from_secs(5);
/// sing's `buf.UDPBufferSize`, which sing-box offers servers as its EDNS0 size.
const UDP_SIZE: u16 = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Config {
    servers: Vec<SocketAddr>,
    search: Vec<String>,
    ndots: usize,
    timeout: Duration,
    attempts: usize,
    rotate: bool,
    use_tcp: bool,
    trust_ad: bool,
}

impl Config {
    fn parse(text: &str) -> (Config, bool) {
        let mut config = Config {
            servers: Vec::new(),
            search: Vec::new(),
            ndots: 1,
            timeout: Duration::from_secs(5),
            attempts: 2,
            rotate: false,
            use_tcp: false,
            trust_ad: false,
        };
        let mut no_reload = false;
        for line in text.lines() {
            if line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            match fields.first().copied() {
                Some("nameserver") if fields.len() > 1 && config.servers.len() < 3 => {
                    if let Ok(ip) = fields[1].parse::<IpAddr>() {
                        config.servers.push(SocketAddr::new(ip, 53));
                    }
                }
                Some("domain") if fields.len() > 1 => config.search = vec![fqdn(fields[1])],
                Some("search") => {
                    config.search = fields[1..]
                        .iter()
                        .map(|domain| fqdn(domain))
                        .filter(|name| name != ".")
                        .collect()
                }
                Some("options") => {
                    for option in &fields[1..] {
                        let number = |prefix: &str| {
                            option
                                .strip_prefix(prefix)
                                .and_then(|value| value.parse::<i64>().ok())
                        };
                        if let Some(value) = number("ndots:") {
                            config.ndots = value.clamp(0, 15) as usize;
                        } else if let Some(value) = number("timeout:") {
                            config.timeout = Duration::from_secs(value.max(1) as u64);
                        } else if let Some(value) = number("attempts:") {
                            config.attempts = value.max(1) as usize;
                        } else {
                            match *option {
                                "rotate" => config.rotate = true,
                                "use-vc" | "usevc" | "tcp" => config.use_tcp = true,
                                "trust-ad" => config.trust_ad = true,
                                "no-reload" => no_reload = true,
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if config.servers.is_empty() {
            config.servers = default_servers();
        }
        (config, no_reload)
    }

    /// The configuration without a file.
    fn missing() -> Config {
        Config {
            servers: default_servers(),
            ..Config::parse("").0
        }
    }

    fn signature(&self) -> Vec<String> {
        let mut signature: Vec<String> = self.servers.iter().map(ToString::to_string).collect();
        signature.extend(self.search.iter().cloned());
        signature.push(format!("ndots:{}", self.ndots));
        signature
    }
}

/// Reads `text` as resolv.conf: one to three servers, and options within their bounds.
#[cfg(feature = "fuzzing")]
pub fn fuzz(text: &str) {
    let (config, _) = Config::parse(text);
    assert!((1..=3).contains(&config.servers.len()), "{config:?}");
    assert!(config.ndots <= 15 && config.attempts >= 1, "{config:?}");
    assert!(config.timeout >= Duration::from_secs(1), "{config:?}");
    assert!(
        config.search.iter().all(|name| name.ends_with('.')),
        "{config:?}"
    );
}

fn default_servers() -> Vec<SocketAddr> {
    vec![
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53),
        SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 53),
    ]
}

fn fqdn(name: &str) -> String {
    if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    }
}

/// The servers of one reading of the file, kept until it changes.
struct Servers {
    config: Config,
    udp: Vec<Udp>,
    tcp: Vec<Tcp>,
    offset: AtomicU32,
}

struct Source {
    checked: Instant,
    modified: Option<SystemTime>,
    no_reload: bool,
    servers: Arc<Servers>,
}

pub struct Local {
    tag: String,
    dialer: Arc<Dialer>,
    path: PathBuf,
    source: Mutex<Source>,
    hosts: File,
    /// The `neighbor_domain` suffixes, canonical with their leading dot.
    neighbor_suffixes: Vec<String>,
    host: Option<Arc<dyn ours_api::host::Host>>,
    mdns: Mdns,
}

impl Local {
    pub fn new(
        tag: &str,
        options: &LocalDNSServerOptions,
        outbounds: &Outbounds<'_>,
        namespaces: &ours_net_sys::netns::Namespaces,
        context: &ours_api::DnsContext,
    ) -> Result<Local, String> {
        let mut neighbor_suffixes = Vec::new();
        for domain in options.neighbor_domain.iter() {
            if !domain.starts_with('.') {
                return Err(format!(
                    "neighbor_domain entry must start with '.': {domain}"
                ));
            }
            neighbor_suffixes.push(canonical(domain));
        }
        let dialer = Arc::new(Dialer::new(
            &options.raw.dialer,
            outbounds,
            namespaces,
            &context.services,
        )?);
        let mut local = Local::with_file(tag, dialer, PathBuf::from(RESOLV_CONF));
        local.neighbor_suffixes = neighbor_suffixes;
        local.host = context.host.clone();
        Ok(local)
    }

    fn with_file(tag: &str, dialer: Arc<Dialer>, path: PathBuf) -> Local {
        let (config, no_reload, modified) = read(&path);
        let servers = servers(tag, config, &dialer);
        let source = Source {
            checked: Instant::now(),
            modified,
            no_reload,
            servers,
        };
        Local {
            tag: tag.to_string(),
            dialer,
            path,
            source: Mutex::new(source),
            hosts: File::new(PathBuf::from(HOSTS)),
            neighbor_suffixes: Vec::new(),
            host: None,
            mdns: Mdns::implicit(tag),
        }
    }

    /// sing-box's `PreferredDomainResolver.Lookup`: A and AAAA from the hosts file, then from the
    /// neighbours a `neighbor_domain` names.
    fn preferred(&self, query: &Message) -> Option<Message> {
        let question = &query.questions[0];
        if question.qtype != TYPE_A && question.qtype != TYPE_AAAA {
            return None;
        }
        let name = canonical(&question.name.to_string());
        let addresses = self.hosts.lookup(&name);
        if !addresses.is_empty() {
            return Some(crate::response::addresses(
                query.id,
                question,
                &addresses,
                crate::fakeip::TTL,
            ));
        }
        let host = neighbour_host(&name, &self.neighbor_suffixes)?;
        let addresses = self.host.as_ref()?.neighbour_addresses(host);
        if addresses.is_empty() {
            return None;
        }
        Some(crate::response::addresses(
            query.id,
            question,
            &addresses,
            crate::fakeip::TTL,
        ))
    }

    /// The servers by the file as it is now, looked at again at most every few seconds.
    fn servers(&self) -> Arc<Servers> {
        let mut source = lock(&self.source);
        if source.no_reload || source.checked.elapsed() < RECHECK {
            return Arc::clone(&source.servers);
        }
        source.checked = Instant::now();
        let modified = std::fs::metadata(&self.path)
            .and_then(|metadata| metadata.modified())
            .ok();
        if modified != source.modified {
            let (config, no_reload, modified) = read(&self.path);
            source.modified = modified;
            source.no_reload = no_reload;
            if config != source.servers.config {
                source.servers = servers(&self.tag, config, &self.dialer);
            }
        }
        Arc::clone(&source.servers)
    }

    async fn query(&self, query: &Message) -> Result<Message, String> {
        let question = &query.questions[0];
        let name = question.name.to_string();
        if name.trim_end_matches('.').ends_with(".onion") || name == "." {
            return Err(format!("invalid domain: {name}"));
        }
        if let Some(response) = self.preferred(query) {
            return Ok(response);
        }
        if is_local_domain(&name) {
            return self.mdns.query(query).await;
        }
        let servers = self.servers();
        let config = &servers.config;
        let mut request = Message::query(question.clone());
        request.id = query.id;
        if config.trust_ad {
            request.flags |= 1 << 5;
        }
        request.additionals.push(Record::opt(UDP_SIZE));
        let count = config.servers.len() as u32;
        let offset = if config.rotate {
            servers.offset.fetch_add(1, Ordering::Relaxed)
        } else {
            0
        };
        let mut last = String::new();
        for _ in 0..config.attempts {
            for index in 0..count {
                let index = ((offset + index) % count) as usize;
                let attempt = async {
                    if config.use_tcp {
                        servers.tcp[index].query(&request).await
                    } else {
                        servers.udp[index].query(&request).await
                    }
                };
                match tokio::time::timeout(config.timeout, attempt).await {
                    Ok(Ok(mut response)) => {
                        response.questions = vec![question.clone()];
                        return Ok(response);
                    }
                    Ok(Err(error)) => last = error,
                    Err(_) => last = format!("no answer in {:?}", config.timeout),
                }
            }
        }
        Err(format!("{name}: {last}"))
    }
}

/// The single label in front of one of the suffixes, as `host` of `host.lan.`.
fn neighbour_host<'a>(name: &'a str, suffixes: &[String]) -> Option<&'a str> {
    suffixes.iter().find_map(|suffix| {
        name.strip_suffix(suffix.as_str())
            .filter(|host| !host.is_empty() && !host.contains('.'))
    })
}

fn read(path: &Path) -> (Config, bool, Option<SystemTime>) {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let (config, no_reload) = Config::parse(&text);
            (
                config,
                no_reload,
                std::fs::metadata(path)
                    .and_then(|metadata| metadata.modified())
                    .ok(),
            )
        }
        Err(_) => (Config::missing(), false, None),
    }
}

fn servers(tag: &str, config: Config, dialer: &Arc<Dialer>) -> Arc<Servers> {
    let udp = config
        .servers
        .iter()
        .map(|&server| Udp::new(tag, server, Arc::clone(dialer)))
        .collect();
    let tcp = config
        .servers
        .iter()
        .map(|&server| Tcp::new(tag, server, Arc::clone(dialer)))
        .collect();
    Arc::new(Servers {
        config,
        udp,
        tcp,
        offset: AtomicU32::new(0),
    })
}

impl crate::transport::Transport for Local {
    fn kind(&self) -> &'static str {
        "local"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(self.query(query))
    }

    fn environment(&self) -> Vec<String> {
        self.servers().config.signature()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_neighbour_host_is_one_label_before_a_suffix() {
        let suffixes = vec![".lan.".to_string(), ".home.arpa.".to_string()];
        assert_eq!(neighbour_host("nas.lan.", &suffixes), Some("nas"));
        assert_eq!(neighbour_host("tv.home.arpa.", &suffixes), Some("tv"));
        assert_eq!(neighbour_host("a.b.lan.", &suffixes), None);
        assert_eq!(neighbour_host("lan.", &suffixes), None);
        assert_eq!(neighbour_host("nas.example.", &suffixes), None);
    }

    #[test]
    fn resolv_conf_reads_as_sing_box_reads_it() {
        let (config, no_reload) = Config::parse(
            "# comment\nnameserver 192.0.2.53\nnameserver bad\nnameserver 2001:db8::53\nnameserver 192.0.2.54\nnameserver 192.0.2.55\n\
             search lan. example.com\noptions ndots:20 timeout:0 attempts:3 rotate use-vc trust-ad no-reload\n",
        );
        assert_eq!(
            config.servers,
            ["192.0.2.53:53", "[2001:db8::53]:53", "192.0.2.54:53"].map(|s| s.parse().unwrap())
        );
        assert_eq!(config.search, ["lan.", "example.com."]);
        assert_eq!(
            (config.ndots, config.timeout, config.attempts),
            (15, Duration::from_secs(1), 3)
        );
        assert!(config.rotate && config.use_tcp && config.trust_ad && no_reload);
        assert_eq!(Config::parse("").0.servers, default_servers());
    }

    #[tokio::test]
    async fn a_server_that_does_not_answer_is_passed_over() {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let answering = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let servers = vec![
            silent.local_addr().unwrap(),
            answering.local_addr().unwrap(),
        ];
        ours_api::task::spawn(async move {
            let mut buffer = vec![0; 4096];
            loop {
                let (length, from) = answering.recv_from(&mut buffer).await.unwrap();
                let query = Message::parse(&buffer[..length]).unwrap();
                assert_eq!(query.edns().map(Record::udp_size), Some(UDP_SIZE));
                let reply = crate::response::addresses(
                    query.id,
                    &query.questions[0],
                    &[IpAddr::from([192, 0, 2, 1])],
                    1,
                );
                answering.send_to(&reply.write(), from).await.unwrap();
            }
        });
        let path = std::env::temp_dir().join(format!("ours-dns-resolv-{}", std::process::id()));
        std::fs::write(&path, "options timeout:1 attempts:1 no-reload\n").unwrap();
        let dialer = Arc::new(Dialer::without_options());
        let local = Local::with_file("local", Arc::clone(&dialer), path.clone());
        std::fs::remove_file(&path).unwrap();
        {
            let mut source = lock(&local.source);
            let config = Config {
                servers,
                ..source.servers.config.clone()
            };
            source.servers = super::servers("local", config, &dialer);
        }
        let name = crate::message::Name::parse("example.com").unwrap();
        let query = Message {
            id: 5,
            ..Message::query(crate::message::Question::new(name, crate::message::TYPE_A))
        };
        let started = Instant::now();
        let response = local.query(&query).await.unwrap();
        assert_eq!(
            (response.id, response.addresses()),
            (5, vec![IpAddr::from([192, 0, 2, 1])])
        );
        assert!(
            started.elapsed() >= Duration::from_secs(1),
            "waited out the silent one"
        );
        drop(silent);
    }
}
