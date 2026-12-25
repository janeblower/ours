//! The module in a running instance: queries filtered by the DNS, `skip_adblock` on an
//! upstream and on a rule, a reload of the section that keeps the DNS and the compiled lists,
//! and the Admin API.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use ours_api::admin::Admin;
use ours_api::{Change, ComponentId, ComponentKind, Metadata, Module, Network, Plan};
use ours_dns_types::message::{Message, Name, Question, TYPE_A};
use ours_json::Value;
use ours_kernel::{Instance, Modules, Runtime};
use ours_mod_adblock::runtime::Shared;
use ours_mod_adblock::syntax::Source;

static LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    ours_mod_router::MODULE,
    ours_mod_dns::MODULE,
    ours_mod_direct::INBOUND,
    ours_mod_direct::OUTBOUND,
    ours_mod_adblock::MODULE,
];
static MODULES: LazyLock<Modules> = LazyLock::new(|| Modules::new(LIST).unwrap());

fn config(adblock: &str, skip_final: bool, list: &str) -> String {
    format!(
        r#"
outbounds:
  direct:
    direct:
dns:
  upstreams:
    local:
      hosts:
        predefined:
          ads.example: 192.0.2.1
          ok.example: 192.0.2.2
          lan.example: 192.0.2.3
          listed.example: 192.0.2.4
      skip_adblock: {skip_final}
    lan:
      hosts:
        predefined:
          lan.example: 192.0.2.3
  rules:
    - match:
        domain_suffix: [lan.example]
      to:
        upstream: lan
        skip_adblock: true
  final:
    upstream: local
route:
  final:
    outbound: direct
adblock:
  rules: ["||ads.example^", "||lan.example^"]
  lists:
    file:
      path: {list}
{adblock}
"#
    )
}

struct Test {
    runtime: Runtime,
    instance: Instance,
    list: std::path::PathBuf,
}

impl Test {
    async fn start(adblock: &str, skip_final: bool) -> Test {
        // Tests run side by side, and a list file another one rewrites is read half written.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let list = std::env::temp_dir().join(format!(
            "ours-adblock-{}-{}.txt",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&list, "||listed.example^\n").unwrap();
        Test::with_list(adblock, skip_final, list).await
    }

    async fn run(config: String, list: std::path::PathBuf) -> Test {
        let runtime = Runtime::new(&[]).unwrap();
        let config = ours_testkit::config(config, &MODULES.decoders());
        let instance = Instance::new(&config, &MODULES).unwrap();
        instance.start(&runtime).await.unwrap();
        Test {
            runtime,
            instance,
            list,
        }
    }

    async fn with_list(adblock: &str, skip_final: bool, list: std::path::PathBuf) -> Test {
        let config = config(adblock, skip_final, list.to_str().unwrap());
        let test = Test::run(config, list).await;
        for _ in 0..500 {
            if test
                .shared()
                .engine()
                .is_some_and(|engine| engine.lists.len() == 2)
            {
                return test;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the list file was not compiled");
    }

    async fn reload(&mut self, adblock: &str) -> Plan {
        let config = ours_testkit::config(
            config(adblock, false, self.list.to_str().unwrap()),
            &MODULES.decoders(),
        );
        self.instance
            .reload(&config, &MODULES, &self.runtime)
            .await
            .unwrap()
            .plan
    }

    fn shared(&self) -> Arc<Shared> {
        self.instance
            .service::<Shared>()
            .expect("adblock is configured")
    }

    async fn ask(&self, name: &str) -> IpAddr {
        let query = Message {
            id: 1,
            ..Message::query(Question::new(Name::parse(name).unwrap(), TYPE_A))
        };
        let metadata = Metadata::new(
            "dns-in".into(),
            "test",
            Network::Udp,
            "192.168.1.10:5353".parse().unwrap(),
            "192.168.1.1:53"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
        );
        let answer = self
            .instance
            .dns()
            .exchange(&query.write(), &metadata, false)
            .await
            .unwrap();
        Message::parse(&answer).unwrap().addresses()[0]
    }

    fn api(&self) -> Arc<dyn ours_api::admin::Endpoints> {
        Arc::clone(
            self.instance
                .service::<Admin>()
                .unwrap()
                .get("adblock")
                .unwrap(),
        )
    }

    fn get(&self, path: &str) -> Value {
        self.api().get(path).unwrap()
    }

    fn post(&self, path: &str, body: &str) -> Result<Value, String> {
        let body = ours_json::parse(body.as_bytes()).unwrap().value;
        self.api().post(path, &body)
    }

    /// The list `name` as `status` tells of it.
    fn list(&self, name: &str) -> Value {
        items(get(&self.get("status"), "lists"))
            .find(|list| get(list, "name") == &string(name))
            .unwrap_or_else(|| panic!("no list {name}"))
    }

    /// Waits for the update of the list `name` to end.
    async fn idle(&self, name: &str) -> Value {
        for _ in 0..500 {
            let list = self.list(name);
            let status = (
                get(&list, "updating"),
                get(&list, "loaded"),
                get(&list, "error"),
            );
            if status.0 == &Value::Bool(false)
                && (status.1 == &Value::Bool(true) || status.2 != &Value::Null)
            {
                return list;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the update of {name} did not end: {:?}", self.list(name));
    }

    fn compiled(&self) -> Arc<ours_mod_adblock::list::Compiled> {
        let loaded = self
            .shared()
            .loaded_for(&Source::Path(self.list.clone()), false)
            .unwrap();
        loaded.compiled.load_full().unwrap()
    }
}

fn get<'a>(value: &'a Value, key: &str) -> &'a Value {
    let Value::Object(members) = value else {
        panic!("{value:?} is no object")
    };
    &members
        .iter()
        .find(|member| member.key == key)
        .unwrap_or_else(|| panic!("no {key} in {value:?}"))
        .value
        .value
}

fn items(value: &Value) -> impl Iterator<Item = Value> {
    let Value::Array(items) = value else {
        panic!("{value:?} is no array")
    };
    items.clone().into_iter().map(|item| item.value)
}

fn string(text: &str) -> Value {
    Value::String(text.into())
}

fn integer(value: &Value) -> u64 {
    let Value::Number(number) = value else {
        panic!("{value:?} is no number")
    };
    number.as_str().parse().unwrap()
}

/// The fields `keys` of an object, `-` for null.
fn row(value: &Value, keys: &[&str]) -> String {
    let field = |key: &&str| match get(value, key) {
        Value::Null => "-".to_string(),
        Value::Bool(value) => value.to_string(),
        Value::Number(number) => number.as_str().to_string(),
        Value::String(text) => text.clone(),
        other => format!("{other:?}"),
    };
    keys.iter().map(field).collect::<Vec<_>>().join(" ")
}

/// A server of lists: counts the requests, answers with `body`, or 503 without one, once `hold`
/// is free.
struct Web {
    address: std::net::SocketAddr,
    requests: AtomicUsize,
    body: std::sync::Mutex<Option<&'static str>>,
    hold: tokio::sync::Mutex<()>,
}

impl Web {
    async fn start(body: Option<&'static str>) -> Arc<Web> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let web = Arc::new(Web {
            address: listener.local_addr().unwrap(),
            requests: AtomicUsize::new(0),
            body: std::sync::Mutex::new(body),
            hold: tokio::sync::Mutex::new(()),
        });
        let served = Arc::clone(&web);
        ours_api::task::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut buffer = [0; 1024];
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(count) => request.extend_from_slice(&buffer[..count]),
                    }
                }
                served.requests.fetch_add(1, Ordering::SeqCst);
                let _free = served.hold.lock().await;
                let (status, body) = match *served.body.lock().unwrap() {
                    Some(body) => ("200 OK", body),
                    None => ("503 Service Unavailable", ""),
                };
                let length = body.len();
                let answer = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        web
    }

    fn serve(&self, body: Option<&'static str>) {
        *self.body.lock().unwrap() = body;
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    /// The section's list `web`, at an address with a token; goes in after the list `file`.
    fn section(&self) -> String {
        format!(
            "    web:\n      url: http://{}/block.txt?token=secret",
            self.address
        )
    }
}

const NULL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_toggle_swaps_the_filter_and_keeps_the_dns_and_the_lists() {
    let mut test = Test::start("", false).await;
    assert_eq!(test.ask("ads.example").await, NULL);
    assert_eq!(test.ask("listed.example").await, NULL);
    assert_eq!(
        test.ask("ok.example").await,
        "192.0.2.2".parse::<IpAddr>().unwrap()
    );
    let (dns, shared, compiled) = (
        Arc::clone(test.instance.dns()),
        test.shared(),
        test.compiled(),
    );

    let plan = test.reload("  enabled: false").await;
    assert_eq!(
        plan.change(&ComponentId::singleton(ComponentKind::Other("adblock"))),
        Some(&Change::Updated)
    );
    assert!(
        Arc::ptr_eq(&dns, test.instance.dns()),
        "a change of the section keeps the DNS"
    );
    assert!(Arc::ptr_eq(&shared, &test.shared()));
    assert!(
        Arc::ptr_eq(&compiled, &test.compiled()),
        "the compiled list is kept while off"
    );
    assert_eq!(
        test.ask("ads.example").await,
        "192.0.2.1".parse::<IpAddr>().unwrap()
    );

    test.reload("").await;
    assert!(Arc::ptr_eq(&dns, test.instance.dns()));
    assert!(
        Arc::ptr_eq(&compiled, &test.compiled()),
        "turning it on compiles nothing"
    );
    assert_eq!(test.ask("ads.example").await, NULL);
    test.instance.close(&test.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_turned_off_filters_nothing_and_stays_compiled() {
    let mut test = Test::start("", false).await;
    let compiled = test.compiled();
    // Written right under the list's `path`, so it is the list's own member.
    test.reload("      enabled: false").await;
    assert_eq!(
        test.ask("listed.example").await,
        "192.0.2.4".parse::<IpAddr>().unwrap()
    );
    assert_eq!(
        test.ask("ads.example").await,
        NULL,
        "the section's rules still filter"
    );
    assert!(Arc::ptr_eq(&compiled, &test.compiled()));
    let status = test.api().get("status").unwrap();
    let Value::Array(lists) = get(&status, "lists") else {
        panic!("lists")
    };
    assert_eq!(get(&lists[0].value, "enabled"), &Value::Bool(false));

    test.reload("").await;
    assert!(
        Arc::ptr_eq(&compiled, &test.compiled()),
        "turning it on compiles nothing"
    );
    assert_eq!(test.ask("listed.example").await, NULL);
    test.instance.close(&test.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skip_adblock_on_a_rule_or_an_upstream_leaves_queries_unchecked() {
    let test = Test::start("", false).await;
    assert_eq!(
        test.ask("lan.example").await,
        "192.0.2.3".parse::<IpAddr>().unwrap(),
        "the rule to `lan` skips adblock"
    );
    test.instance.close(&test.runtime).await;

    let test = Test::start("", true).await;
    assert_eq!(
        test.ask("ads.example").await,
        "192.0.2.1".parse::<IpAddr>().unwrap(),
        "the upstream skips adblock"
    );
    let log = test.api().get("log").unwrap();
    let Value::Array(entries) = get(&log, "entries") else {
        panic!("entries")
    };
    assert_eq!(
        get(&entries[0].value, "result"),
        &Value::String("not_checked".into())
    );
    assert_eq!(
        get(&entries[0].value, "upstream"),
        &Value::String("local".into())
    );
    test.instance.close(&test.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_admin_api_reports_and_pauses() {
    let test = Test::start("  log: {size: 100}", false).await;
    let api = test.api();
    assert_eq!(test.ask("ads.example").await, NULL);
    assert_eq!(
        test.ask("ok.example").await,
        "192.0.2.2".parse::<IpAddr>().unwrap()
    );

    let status = api.get("status").unwrap();
    assert_eq!(get(&status, "rules"), &Value::Number(3u64.into()));
    assert_eq!(get(&status, "active"), &Value::Bool(true));
    let stats = api.get("stats?period=86400").unwrap();
    assert_eq!(
        (get(&stats, "total"), get(&stats, "blocked")),
        (&Value::Number(2u64.into()), &Value::Number(1u64.into()))
    );
    let log = api.get("log?result=blocked").unwrap();
    let Value::Array(entries) = get(&log, "entries") else {
        panic!("entries")
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(
        get(&entries[0].value, "rule"),
        &Value::String("||ads.example^".into())
    );
    assert_eq!(
        get(&entries[0].value, "list"),
        &Value::String("rules".into())
    );

    let body = |text: &str| ours_json::parse(text.as_bytes()).unwrap().value;
    let checked = api
        .post("check", &body(r#"{"domain": "x.listed.example"}"#))
        .unwrap();
    assert_eq!(get(&checked, "list"), &Value::String("file".into()));

    api.post("pause", &body(r#"{"minutes": 10}"#)).unwrap();
    assert_eq!(
        test.ask("ads.example").await,
        "192.0.2.1".parse::<IpAddr>().unwrap()
    );
    api.post("pause", &body(r#"{"minutes": 0}"#)).unwrap();
    let error = api
        .post("pause", &body(&format!(r#"{{"minutes": {}}}"#, u64::MAX)))
        .unwrap_err();
    assert!(error.contains("at most a week"), "{error}");
    api.post("stop", &body(r#"{"stopped": true}"#)).unwrap();
    assert_eq!(
        test.ask("ads.example").await,
        "192.0.2.1".parse::<IpAddr>().unwrap()
    );
    api.post("stop", &body(r#"{"stopped": false}"#)).unwrap();
    assert_eq!(test.ask("ads.example").await, NULL);
    test.instance.close(&test.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_may_have_filtering_off_or_fewer_lists() {
    let test = Test::start(
        "  clients:\n    tv:\n      match: {source: 192.168.1.0/24}\n      enabled: false",
        false,
    )
    .await;
    assert_eq!(
        test.ask("ads.example").await,
        "192.0.2.1".parse::<IpAddr>().unwrap(),
        "filtering is off for the client"
    );
    test.instance.close(&test.runtime).await;

    let test = Test::start(
        "  clients:\n    tv:\n      match: {source: 192.168.1.10}\n      lists: []",
        false,
    )
    .await;
    assert_eq!(
        test.ask("listed.example").await,
        "192.0.2.4".parse::<IpAddr>().unwrap(),
        "the list does not apply to the client"
    );
    assert_eq!(
        test.ask("ads.example").await,
        NULL,
        "the rules of the section still do"
    );
    test.instance.close(&test.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compiled_lists_and_statistics_outlive_a_restart() {
    let data = std::env::temp_dir().join(format!("ours-adblock-data-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let section = format!("  stats:\n    path: {}", data.display());
    let test = Test::start(&section, false).await;
    assert_eq!(test.ask("listed.example").await, NULL);
    let list = test.list.clone();
    test.instance.close(&test.runtime).await;
    assert!(
        data.join("stats.json").exists(),
        "statistics are written on close"
    );
    assert_eq!(
        std::fs::read_dir(data.join("lists")).unwrap().count(),
        1,
        "the compiled list is kept"
    );

    std::fs::remove_file(&list).unwrap();
    let test = Test::with_list(&section, false, list).await;
    assert_eq!(
        test.ask("listed.example").await,
        NULL,
        "the list compiled before serves though its file is gone"
    );
    let stats = test.api().get("stats").unwrap();
    assert_eq!(
        get(&stats, "total"),
        &Value::Number(2u64.into()),
        "the first run's query is counted"
    );
    test.instance.close(&test.runtime).await;
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enforce_on_route_refuses_connections_to_blocked_names() {
    use ours_api::Veto;
    let destination = |name: &str| {
        Metadata::new(
            "in".into(),
            "test",
            Network::Tcp,
            "192.168.1.10:40000".parse().unwrap(),
            ours_api::Destination::Domain(name.into(), 443),
        )
    };
    let test = Test::start("", false).await;
    assert_eq!(
        test.shared().refuse(&destination("ads.example")),
        None,
        "off by default"
    );
    test.instance.close(&test.runtime).await;
    let test = Test::start("  enforce_on_route: true", false).await;
    assert!(
        test.instance
            .service::<ours_api::dispatch::Vetoes>()
            .is_some()
    );
    assert_eq!(
        test.shared()
            .refuse(&destination("x.ads.example"))
            .as_deref(),
        Some("adblock ||ads.example^")
    );
    assert_eq!(test.shared().refuse(&destination("ok.example")), None);
    test.instance.close(&test.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_without_a_version_is_tried_again_soon() {
    let web = Web::start(None).await;
    let test = Test::start(&web.section(), false).await;
    for wait in [10, 30, 60, 60] {
        let list = test.idle("web").await;
        let left = integer(get(&list, "next_try")).saturating_sub(ours_mod_adblock::runtime::now());
        assert!(
            left <= wait && left + 5 > wait,
            "tried again in {left} s, not {wait}"
        );
        assert_eq!(
            row(&list, &["loaded", "updated", "error"]),
            "false - unexpected status: 503 Service Unavailable"
        );
        assert_eq!(
            row(&test.get("summary"), &["active", "loaded", "total"]),
            "true 1 2"
        );
        let started = test.post("update", r#"{"name": "web"}"#).unwrap();
        assert_eq!(integer(get(&started, "started")), 1);
    }
    test.idle("web").await;

    web.serve(Some("||web.example^\n"));
    test.post("update", r#"{"name": "web"}"#).unwrap();
    let list = test.idle("web").await;
    assert_eq!(row(&list, &["loaded", "error", "next_try"]), "true - -");
    let updated = integer(get(&list, "updated"));
    assert_eq!(
        row(&test.get("summary"), &["active", "loaded", "total"]),
        "true 2 2"
    );

    // What works stays, with its date, and the update after an error is not put off.
    web.serve(None);
    test.post("update", "{}").unwrap();
    let list = test.idle("web").await;
    assert_eq!(row(&list, &["loaded", "rules"]), "true 1");
    assert_eq!(integer(get(&list, "updated")), updated);
    let left = integer(get(&list, "next_try")).saturating_sub(ours_mod_adblock::runtime::now());
    assert!((295..=300).contains(&left), "tried again in {left} s");
    web.serve(Some("||web.example^\n||more.example^\n"));
    test.post("update", "{}").unwrap();
    let list = test.idle("web").await;
    assert_eq!(row(&list, &["rules", "error", "next_try"]), "2 - -");
    test.instance.close(&test.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_on_its_way_is_not_asked_for_again() {
    let web = Web::start(Some("||web.example^\n")).await;
    let hold = web.hold.lock().await;
    let test = Test::start(&web.section(), false).await;
    let started = |body: &str| integer(get(&test.post("update", body).unwrap(), "started"));
    assert_eq!(
        row(&test.list("web"), &["updating", "loaded"]),
        "true false"
    );
    assert_eq!(
        started(r#"{"name": "web"}"#),
        0,
        "the first download goes on"
    );
    drop(hold);
    test.idle("web").await;

    let hold = web.hold.lock().await;
    assert_eq!(started(r#"{"name": "web"}"#), 1);
    assert_eq!(started(r#"{"name": "web"}"#), 0);
    assert_eq!(
        started(r#"{"kind": "allow"}"#),
        0,
        "there are no allow lists"
    );
    assert_eq!(started(r#"{"name": "file", "kind": "block"}"#), 1);
    drop(hold);
    test.idle("web").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(web.requests(), 2, "an update pressed twice downloads once");

    for (body, want) in [
        (r#"{"name": "none"}"#, "no list `none`"),
        (r#"{"name": "web", "kind": "allow"}"#, "no list `web`"),
        (r#"{"kind": "rules"}"#, "kind: expected block or allow"),
    ] {
        assert_eq!(test.post("update", body).unwrap_err(), want);
    }
    test.instance.close(&test.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_quotes_no_token_and_no_line_of_a_file() {
    let web = Web::start(Some("||web.example^$popup\n")).await;
    let list = std::env::temp_dir().join(format!("ours-adblock-quote-{}", std::process::id()));
    std::fs::write(
        &list,
        "||listed.example^\npassword = \"hunter2\"\nkey$hunter3\n||a.example^$dnstype=hunter4\n",
    )
    .unwrap();
    let config = config(&web.section(), false, list.to_str().unwrap());
    let test = Test::run(config, list.clone()).await;
    test.idle("file").await;
    let shown = test.idle("web").await;
    assert_eq!(
        get(get(&shown, "source"), "url"),
        &Value::String(format!("http://{}/block.txt?…", web.address))
    );
    let warnings = |name: &str| -> Vec<String> {
        items(get(&test.list(name), "warnings"))
            .map(|warning| row(&warning, &["line", "problem", "what", "text"]))
            .collect()
    };
    assert_eq!(
        warnings("web"),
        ["1 modifier $popup modifier $popup is not for DNS, rule skipped"]
    );
    assert_eq!(
        warnings("file"),
        ["2 syntax - ", "3 modifier - ", "4 value $dnstype "]
    );
    let status = ours_json::to_string_pretty(&test.get("status"));
    assert!(!status.contains("hunter") && !status.contains("secret"));
    test.instance.close(&test.runtime).await;
    let _ = std::fs::remove_file(&list);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_log_numbers_queries_and_says_why_one_was_not_checked() {
    const TV: &str =
        "  clients:\n    tv:\n      match: {source: 192.168.1.10}\n      enabled: false\n";
    let mut test = Test::start("", false).await;
    test.ask("ads.example").await;
    test.ask("lan.example").await;
    test.reload(TV).await;
    test.ask("ads.example").await;
    test.post("pause", r#"{"minutes": 10}"#).unwrap();
    test.ask("ads.example").await;
    test.post("stop", r#"{"stopped": true}"#).unwrap();
    test.ask("ads.example").await;
    test.reload("  enabled: false").await;
    test.ask("ads.example").await;
    assert_eq!(
        row(&test.get("summary"), &["enabled", "active", "stopped"]),
        "false false true"
    );

    let log = test.get("log");
    let entries: Vec<Value> = items(get(&log, "entries")).collect();
    let reasons: Vec<String> = entries
        .iter()
        .map(|entry| row(entry, &["reason"]))
        .collect();
    assert_eq!(
        reasons,
        ["off", "stopped", "paused", "client", "skip_adblock", "-"]
    );
    let ids: Vec<u64> = entries
        .iter()
        .map(|entry| integer(get(entry, "id")))
        .collect();
    assert!(ids.windows(2).all(|pair| pair[0] == pair[1] + 1), "{ids:?}");
    test.ask("ok.example").await;
    let newest = test.get("log?limit=1");
    let entry = items(get(&newest, "entries")).next().unwrap();
    assert_eq!(integer(get(&entry, "id")), ids[0] + 1);

    for (query, shown, matched) in [
        ("limit=2", 2, 7),
        ("limit=2&result=not_checked", 2, 6),
        ("search=+RULES+", 1, 1),
        ("search=nothing", 0, 0),
    ] {
        let log = test.get(&format!("log?{query}"));
        assert_eq!(
            (
                items(get(&log, "entries")).count(),
                integer(get(&log, "matched"))
            ),
            (shown, matched),
            "{query}"
        );
    }
    test.instance.close(&test.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_answers_for_what_is_pasted_and_for_a_client() {
    let test = Test::start(
        "  clients:\n    tv:\n      match: {source: 192.168.1.10}\n      enabled: false\n    kid:\n      match: {source: 192.168.1.20}\n      lists: []\n  allow_lists:\n    more:\n      url: http://127.0.0.1:1/x\n      enabled: false\n",
        false,
    )
    .await;
    let check = |body: &str| {
        let checked = test.post("check", body).unwrap();
        row(
            &checked,
            &[
                "domain", "result", "rule", "list", "reason", "who", "active",
            ],
        )
    };
    let blocked = "x.ads.example blocked ||ads.example^ rules - - true";
    assert_eq!(
        check(r#"{"domain": "https://X.ads.example:8443/a?b"}"#),
        blocked
    );
    assert_eq!(
        check(r#"{"domain": "x.ads.example", "client": "—"}"#),
        blocked,
        "an unknown client is anyone"
    );
    assert_eq!(
        check(r#"{"domain": "пример.рф"}"#),
        "xn--e1afmkfd.xn--p1ai answered - - - - true"
    );
    for client in ["tv", "192.168.1.10"] {
        assert_eq!(
            check(&format!(
                r#"{{"domain": "ads.example", "client": "{client}"}}"#
            )),
            "ads.example not_checked - - client tv true"
        );
    }
    for client in ["kid", "192.168.1.20"] {
        assert_eq!(
            check(&format!(
                r#"{{"domain": "listed.example", "client": "{client}"}}"#
            )),
            "listed.example answered - - - kid true"
        );
    }
    test.post("pause", r#"{"minutes": 10}"#).unwrap();
    assert_eq!(
        check(r#"{"domain": "x.ads.example"}"#),
        "x.ads.example blocked ||ads.example^ rules - - false",
        "a pause changes no verdict"
    );
    assert_eq!(
        test.post("check", r#"{"domain": "two words"}"#)
            .unwrap_err(),
        "not a domain: two words"
    );
    let summary = test.get("summary");
    assert_eq!(
        row(&summary, &["loaded", "total"]),
        "1 1",
        "a list that is off does not count"
    );
    assert_eq!(
        integer(get(&summary, "paused_until")),
        integer(get(&test.get("status"), "paused_until"))
    );
    test.instance.close(&test.runtime).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_tells_what_a_rewrite_answers_and_a_rule_is_judged_without_being_added() {
    let list = std::env::temp_dir().join(format!("ours-adblock-rewrite-{}", std::process::id()));
    std::fs::write(
        &list,
        "||r.example^$dnsrewrite=192.0.2.7\n||r.example^$dnsrewrite=192.0.2.8\n||gone.example^$dnsrewrite=NXDOMAIN\n",
    )
    .unwrap();
    let test = Test::with_list("", false, list.clone()).await;
    for (domain, want) in [
        ("r.example", "rewritten 192.0.2.7, 192.0.2.8"),
        ("gone.example", "rewritten NXDOMAIN"),
        ("ads.example", "blocked -"),
    ] {
        let checked = test
            .post("check", &format!(r#"{{"domain": "{domain}"}}"#))
            .unwrap();
        assert_eq!(row(&checked, &["result", "target"]), want, "{domain}");
    }
    for (rule, want) in [
        ("||new.example^", "- - false"),
        ("||new.example^$popup", "modifier $popup false"),
        ("! note", "- - true"),
    ] {
        let judged = test
            .post("rule", &format!(r#"{{"text": "{rule}"}}"#))
            .unwrap();
        assert_eq!(
            row(&judged, &["problem", "what", "comment"]),
            want,
            "{rule}"
        );
    }
    let checked = test.post("check", r#"{"domain": "new.example"}"#).unwrap();
    assert_eq!(row(&checked, &["result"]), "answered");
    test.instance.close(&test.runtime).await;
    let _ = std::fs::remove_file(&list);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clearing_leaves_no_query_on_disk() {
    let data = std::env::temp_dir().join(format!("ours-adblock-clear-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let section = format!(
        "  stats:\n    path: {}\n  log:\n    file: true",
        data.display()
    );
    let test = Test::start(&section, false).await;
    let file = data.join("querylog.jsonl");
    let old = data.join("querylog.jsonl.1");
    test.ask("ads.example").await;
    test.shared().flush();
    assert!(file.exists());
    // The previous file lies elsewhere, behind a link.
    let elsewhere = data.join("elsewhere");
    std::fs::write(&elsewhere, "{}\n").unwrap();
    std::os::unix::fs::symlink(&elsewhere, &old).unwrap();
    test.ask("listed.example").await;

    let cleared = test.post("clear_stats", "{}").unwrap();
    assert_eq!(row(&cleared, &["cleared"]), "true");
    let size = |file: &std::path::Path| std::fs::metadata(file).unwrap().len();
    assert_eq!((size(&file), size(&elsewhere)), (0, 0));
    let stats = std::fs::read_to_string(data.join("stats.json")).unwrap();
    assert!(!stats.contains("ads.example"), "{stats}");
    let list = test.list.clone();
    test.instance.close(&test.runtime).await;
    assert_eq!(size(&file), 0, "nothing was left on its way to the file");

    let test = Test::with_list(&section, false, list).await;
    assert_eq!(integer(get(&test.get("stats"), "total")), 0);
    std::fs::remove_file(&old).unwrap();
    std::fs::create_dir(&old).unwrap();
    let error = test.post("clear_stats", "{}").unwrap_err();
    assert!(error.starts_with("clear "), "{error}");
    test.instance.close(&test.runtime).await;
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_dns_there_is_nothing_to_filter() {
    let config = "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\nadblock:\n  rules: ['||ads.example^']\n";
    let test = Test::run(config.into(), std::path::PathBuf::new()).await;
    for path in ["summary", "status"] {
        assert_eq!(
            row(&test.get(path), &["enabled", "active", "no_dns"]),
            "true false true",
            "{path}"
        );
    }
    test.instance.close(&test.runtime).await;
}
