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
