//! Remote rule-sets, downloaded from a local server through the direct outbound: at start, then
//! on their interval, asking by ETag whether they changed.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ours_api::{Destination, Metadata, Network, unavailable};
use std::sync::LazyLock;

use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, _cx| match blocks.kind().unwrap_or_default() {
        "direct" => ours_mod_direct::build(
            tag,
            blocks.protocol()?,
            _cx.default_mark,
            _cx.dns,
            &ours_mod_dial::Factory,
        ),
        other => Err(unavailable("outbound", other, &["direct"])),
    };
static REGISTRY_LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    // The router's own module: its unit publishes the HTTP clients remote rule-sets download with.
    ours_mod_router::MODULE,
    Module {
        name: "test",
        requires: &[],
        provides: &[Provide::Outbound {
            key: "direct",
            decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
            build: REGISTRY_OUTBOUND,
        }],
    },
];
static REGISTRY: LazyLock<Modules> = LazyLock::new(|| Modules::new(REGISTRY_LIST).unwrap());

/// What the server answers with: a status, an ETag and a body.
#[derive(Clone)]
struct Served {
    status: &'static str,
    etag: &'static str,
    body: Vec<u8>,
}

struct Server {
    address: SocketAddr,
    served: Arc<Mutex<Served>>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    async fn start(served: Served) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let served = Arc::new(Mutex::new(served));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (serving, seen) = (Arc::clone(&served), Arc::clone(&requests));
        ours_api::task::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                let mut byte = [0];
                while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).await.unwrap_or(0) == 1
                {
                    head.push(byte[0]);
                }
                let head = String::from_utf8(head).unwrap();
                let asked = head
                    .lines()
                    .find_map(|line| line.strip_prefix("If-None-Match: "))
                    .unwrap_or_default()
                    .to_string();
                let answer = serving.lock().unwrap().clone();
                let response = if !asked.is_empty() && asked == answer.etag {
                    b"HTTP/1.1 304 Not Modified\r\n\r\n".to_vec()
                } else {
                    let head = format!(
                        "HTTP/1.1 {}\r\nETag: {}\r\nContent-Length: {}\r\n\r\n",
                        answer.status,
                        answer.etag,
                        answer.body.len()
                    );
                    [head.into_bytes(), answer.body].concat()
                };
                seen.lock().unwrap().push(head);
                let _ = stream.write_all(&response).await;
            }
        });
        Server {
            address,
            served,
            requests,
        }
    }

    fn serve(&self, served: Served) {
        *self.served.lock().unwrap() = served;
    }

    fn requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|head| {
                head.lines()
                    .find_map(|line| line.strip_prefix("If-None-Match: "))
                    .unwrap_or_default()
                    .to_string()
            })
            .collect()
    }

    fn user_agents(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .flat_map(|head| head.lines())
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
            .map(|(_, value)| value.trim().to_string())
            .collect()
    }
}

fn source(suffix: &str, etag: &'static str) -> Served {
    let body =
        format!(r#"{{"version": 3, "rules": [{{"domain_suffix": "{suffix}"}}]}}"#).into_bytes();
    Served {
        status: "200 OK",
        etag,
        body,
    }
}

fn config(rule_set: &str) -> ours_api::config::Config {
    let text = format!(
        r#"{{"outbounds": {{"direct": {{"direct": null}}}}, "rule_sets": {{{rule_set}}},
            "route": {{"rules": [{{"match": {{"rule_set": "s"}}, "to": {{"outbound": "direct"}}}}], "final": {{"outbound": "direct"}}}}}}"#
    );
    ours_testkit::config(text.as_bytes(), &REGISTRY.decoders())
}

fn matches(instance: &Instance, host: &str) -> bool {
    let source = "192.0.2.1:1000".parse().unwrap();
    let metadata = Metadata::new(
        "in".into(),
        "test",
        Network::Tcp,
        source,
        Destination::Domain(host.into(), 443),
    );
    instance.rules().matches(0, &metadata, None)
}

async fn eventually(instance: &Instance, host: &str, want: bool) {
    for _ in 0..300 {
        if matches(instance, host) == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "{host} should {}match by now",
        if want { "" } else { "not " }
    );
}

/// Waits for the server to have been asked `count` times, a few update intervals at most.
async fn asked(server: &Server, count: usize) -> Vec<String> {
    for _ in 0..500 {
        let requests = server.requests();
        if requests.len() >= count {
            return requests;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("expected {count} requests, got {:?}", server.requests());
}

#[tokio::test]
async fn downloaded_at_start_and_again_on_the_interval() {
    let server = Server::start(source("a.example", "\"1\"")).await;
    let rule_set = format!(
        r#""s": {{"remote": {{"url": "http://{}/s.json", "update": "1s"}}}}"#,
        server.address
    );
    let runtime = Runtime::new(&[]).unwrap();
    let instance = Instance::new(&config(&rule_set), &REGISTRY).unwrap();
    assert!(
        !matches(&instance, "www.a.example"),
        "nothing before it starts"
    );
    instance.start(&runtime).await.unwrap();
    assert!(matches(&instance, "www.a.example"));
    assert_eq!(server.requests(), [""]);
    assert_eq!(server.user_agents(), [ours_http::USER_AGENT]);

    assert_eq!(
        asked(&server, 2).await[..2],
        ["", "\"1\""],
        "asks whether it changed"
    );
    assert!(matches(&instance, "www.a.example"), "not modified");

    server.serve(source("b.example", "\"2\""));
    eventually(&instance, "www.b.example", true).await;
    assert!(!matches(&instance, "www.a.example"));

    server.serve(Served {
        status: "500 Internal Server Error",
        etag: "",
        body: Vec::new(),
    });
    // The request after the failed one shows that one was handled.
    let failed = server.requests().len() + 1;
    asked(&server, failed + 1).await;
    assert!(
        matches(&instance, "www.b.example"),
        "a failed update keeps the rules"
    );

    instance.close(&runtime).await;
    let asked = server.requests().len();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        server.requests().len(),
        asked,
        "closed, it is no longer updated"
    );
}

#[tokio::test]
async fn an_initial_file_comes_first_then_a_download() {
    let server = Server::start(source("b.example", "\"1\"")).await;
    let dir = std::env::temp_dir().join(format!("ours-router-remote-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("s.json"),
        r#"{"version": 3, "rules": [{"domain_suffix": "a.example"}]}"#,
    )
    .unwrap();
    let rule_set = format!(
        r#""s": {{"remote": {{"url": "http://{}/s.json", "initial_path": "{}/{{tag}}.json"}}}}"#,
        server.address,
        dir.display()
    );
    let runtime = Runtime::new(&[]).unwrap();
    let instance = Instance::new(&config(&rule_set), &REGISTRY).unwrap();
    instance.start(&runtime).await.unwrap();
    eventually(&instance, "www.b.example", true).await;
    assert!(!matches(&instance, "www.a.example"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn binary_rule_sets_download_too() {
    let body = std::fs::read(format!(
        "{}/../../../libs/srs/tests/data/domains-v3.srs",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let server = Server::start(Served {
        status: "200 OK",
        etag: "",
        body,
    })
    .await;
    let rule_set = format!(
        r#""s": {{"remote": {{"url": "http://{}/geo.srs?v=1", "format": "binary"}}}}"#,
        server.address
    );
    let runtime = Runtime::new(&[]).unwrap();
    let instance = Instance::new(&config(&rule_set), &REGISTRY).unwrap();
    instance.start(&runtime).await.unwrap();
    assert!(matches(&instance, "x.root.example"));
}

/// Waits for `host` to match, longer than the first retry after a failed download.
async fn matches_after_a_retry(instance: &Instance, host: &str) {
    for _ in 0..100 {
        if matches(instance, host) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{host} should match once the download is retried");
}

#[tokio::test]
async fn a_failed_first_download_starts_empty_and_is_retried() {
    let server = Server::start(Served {
        status: "503 Service Unavailable",
        etag: "",
        body: Vec::new(),
    })
    .await;
    let rule_set = format!(r#""s": {{"remote": "http://{}/s.json"}}"#, server.address);
    let runtime = Runtime::new(&[]).unwrap();
    let instance = Instance::new(&config(&rule_set), &REGISTRY).unwrap();
    instance
        .start(&runtime)
        .await
        .expect("a rule-set the network cannot reach yet stops nothing");
    assert!(!matches(&instance, "www.a.example"));
    server.serve(source("a.example", "\"1\""));
    matches_after_a_retry(&instance, "www.a.example").await;
    instance.close(&runtime).await;
}

#[tokio::test]
async fn a_failed_update_is_retried_before_the_interval() {
    let server = Server::start(Served {
        status: "503 Service Unavailable",
        etag: "",
        body: Vec::new(),
    })
    .await;
    let dir = std::env::temp_dir().join(format!("ours-router-retry-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("s.json"),
        r#"{"version": 3, "rules": [{"domain_suffix": "a.example"}]}"#,
    )
    .unwrap();
    // The initial file is updated at once; that download fails, and the interval is a day.
    let rule_set = format!(
        r#""s": {{"remote": {{"url": "http://{}/s.json", "initial_path": "{}/{{tag}}.json"}}}}"#,
        server.address,
        dir.display()
    );
    let runtime = Runtime::new(&[]).unwrap();
    let instance = Instance::new(&config(&rule_set), &REGISTRY).unwrap();
    instance.start(&runtime).await.unwrap();
    assert!(matches(&instance, "www.a.example"));
    while server.requests().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    server.serve(source("b.example", "\"1\""));
    matches_after_a_retry(&instance, "www.b.example").await;
    instance.close(&runtime).await;
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn failures_name_the_rule_set() {
    let error = |rule_set: &str| Instance::new(&config(rule_set), &REGISTRY).err().unwrap();
    let url = r#""url": "http://127.0.0.1/s.json""#;
    assert_eq!(
        error(&format!(
            r#""s": {{"remote": {{{url}, "via": "direct", "http_client": {{"detour": "direct"}}}}}}"#
        )),
        "rule-set `s`: `http_client` and `download_detour` name two ways to download: write one"
    );
    assert_eq!(
        error(&format!(
            r#""s": {{"remote": {{{url}, "http_client": {{"version": 2, "disable_version_fallback": true}}}}}}"#
        )),
        "rule-set `s`: http_client: HTTP/2 is not implemented yet"
    );
    let text = format!(
        r#"{{"outbounds": {{"direct": {{"direct": null}}}}, "rule_sets": {{"s": {{"remote": {{{url}, "http_client": {{"fwmark": 1}}}}}}}}, "route": {{"final": {{"outbound": "direct"}}}}}}"#
    );
    let refused = ours_testkit::try_config(text.as_bytes(), &REGISTRY.decoders()).unwrap_err();
    assert!(refused.contains("unknown field `fwmark`"), "{refused}");
    assert_eq!(
        error(&format!(
            r#""s": {{"remote": {{{url}, "http_client": {{"tls": {{"reality": {{"public_key": "k"}}}}}}}}}}"#
        )),
        "rule-set `s`: reality needs `utls`, as `utls: {fingerprint: chrome}`"
    );
    let clients = [
        r#"{"detour": "direct"}"#,
        r#"{"detour": "direct", "version": 1}"#,
        r#"{"version": 3}"#,
        r#"{"headers": {"Host": "example.com"}, "tls": {"sni": "example.com"}}"#,
        r#"{"tls": {"utls": {"fingerprint": "firefox"}}}"#,
    ];
    for client in clients {
        assert!(
            Instance::new(
                &config(&format!(
                    r#""s": {{"remote": {{{url}, "http_client": {client}}}}}"#
                )),
                &REGISTRY
            )
            .is_ok(),
            "{client}"
        );
    }
}

#[tokio::test]
async fn http_clients_are_found_by_tag_and_by_default() {
    let server = Server::start(source("root.example", "")).await;
    let with_clients = |rule_set: &str, default: &str| {
        let text = format!(
            r#"{{"outbounds": {{"direct": {{"direct": null}}}},
                "http_clients": {{"unbuilt": {{"version": 2, "disable_version_fallback": true}}, "open": {{"detour": "direct", "headers": {{"user-agent": "rule-set-test"}}}}}},
                "rule_sets": {{{rule_set}}},
                "route": {{"rules": [{{"match": {{"rule_set": "s"}}, "to": {{"outbound": "direct"}}}}], "final": {{"outbound": "direct"}}{default}}}}}"#
        );
        ours_testkit::config(text.as_bytes(), &REGISTRY.decoders())
    };
    let url = format!(r#""url": "http://{}/s.json""#, server.address);
    let runtime = Runtime::new(&[]).unwrap();

    let named = Instance::new(
        &with_clients(
            &format!(r#""s": {{"remote": {{{url}, "http_client": "open"}}}}"#),
            "",
        ),
        &REGISTRY,
    )
    .unwrap();
    named.start(&runtime).await.unwrap();
    assert!(matches(&named, "x.root.example"));

    // With no default named, the first client is the default.
    let first = Instance::new(
        &with_clients(&format!(r#""s": {{"remote": {{{url}}}}}"#), ""),
        &REGISTRY,
    )
    .err()
    .unwrap();
    assert_eq!(
        first,
        "rule-set `s`: http_client: HTTP/2 is not implemented yet"
    );

    let chosen = Instance::new(
        &with_clients(
            &format!(r#""s": {{"remote": {{{url}}}}}"#),
            r#", "default_http_client": "open""#,
        ),
        &REGISTRY,
    )
    .unwrap();
    chosen.start(&runtime).await.unwrap();
    assert!(matches(&chosen, "x.root.example"));
    assert_eq!(server.user_agents(), ["rule-set-test", "rule-set-test"]);
}

fn cached_config(rule_set: &str, cache: &std::path::Path) -> ours_api::config::Config {
    let text = format!(
        r#"{{"outbounds": {{"direct": {{"direct": null}}}}, "rule_sets": {{{rule_set}}},
            "route": {{"rules": [{{"match": {{"rule_set": "s"}}, "to": {{"outbound": "direct"}}}}], "final": {{"outbound": "direct"}}}},
            "cache": {{"path": "{}"}}}}"#,
        cache.display()
    );
    ours_testkit::config(text.as_bytes(), &REGISTRY.decoders())
}

#[tokio::test]
async fn the_cache_file_saves_a_download_for_the_next_start() {
    let cache =
        std::env::temp_dir().join(format!("ours-router-remote-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache);
    let server = Server::start(source("a.example", "\"1\"")).await;
    let remote = |url: &str, interval: &str| {
        format!(
            r#""s": {{"remote": {{"url": "http://{}{url}", "format": "source", "update": "{interval}"}}}}"#,
            server.address
        )
    };
    let runtime = Runtime::new(&[]).unwrap();
    let run = |rule_set: String| {
        let (runtime, cache) = (&runtime, &cache);
        async move {
            let instance = Instance::new(&cached_config(&rule_set, cache), &REGISTRY).unwrap();
            instance.start(runtime).await.unwrap();
            instance
        }
    };

    let instance = run(remote("/s.json", "1h")).await;
    assert!(matches(&instance, "www.a.example"));
    instance.close(&runtime).await;
    drop(instance);

    server.serve(source("b.example", "\"2\""));
    let instance = run(remote("/s.json", "1h")).await;
    assert!(matches(&instance, "www.a.example"), "from the cache file");
    assert_eq!(
        server.requests(),
        [""],
        "not downloaded before its interval is up"
    );
    instance.close(&runtime).await;
    drop(instance);

    let instance = run(remote("/s.json?moved", "1s")).await;
    assert!(
        matches(&instance, "www.b.example"),
        "saved from another URL, so downloaded"
    );
    instance.close(&runtime).await;
    drop(instance);

    let instance = run(remote("/s.json?moved", "1s")).await;
    assert_eq!(server.requests().len(), 2);
    assert_eq!(
        asked(&server, 3).await[2],
        "\"2\"",
        "asks by the saved ETag once the interval is up"
    );
    assert!(matches(&instance, "www.b.example"));
    instance.close(&runtime).await;
    std::fs::remove_dir_all(&cache).unwrap();
}
