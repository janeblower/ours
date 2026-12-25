//! The DNS router walking its rules as sing-box 1.14.4 does, in either mode.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ours_api::BoxFuture;
use ours_api::dns::Failure;
use ours_api::options::DomainStrategy;
use ours_mod_dns::client::{Client, ClientOptions, QueryOptions, Server};
use ours_mod_dns::message::{RCODE_SUCCESS, TYPE_A};
use ours_mod_dns::router::Router;
use ours_mod_dns::rules::{LookupOptions, Query};
use ours_mod_dns::{Message, Name, Question, Transport, response};

/// sing-box's `fakeDNSTransport`.
struct Fake {
    tag: &'static str,
    delay: Duration,
    rcode: u16,
    address: Option<IpAddr>,
    failure: Option<&'static str>,
    asked: AtomicUsize,
}

fn fake(tag: &'static str, delay: u64, rcode: u16, address: Option<&str>) -> Arc<Fake> {
    Arc::new(Fake {
        tag,
        delay: Duration::from_millis(delay),
        rcode,
        address: address.map(|address| address.parse().unwrap()),
        failure: None,
        asked: AtomicUsize::new(0),
    })
}

impl Fake {
    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl Transport for Fake {
    fn kind(&self) -> &'static str {
        "fake"
    }

    fn tag(&self) -> &str {
        self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            if let Some(failure) = self.failure {
                return Err(failure.to_string());
            }
            if self.rcode != RCODE_SUCCESS {
                return Ok(response::status(query, self.rcode));
            }
            Ok(response::addresses(
                query.id,
                &query.questions[0],
                &[self.address.unwrap()],
                300,
            ))
        })
    }
}

/// A router over these servers, `final` the default, with the cache off.
fn router(rules: &str, transports: &[Arc<Fake>]) -> Router {
    let servers_json: Vec<String> = ["x", "y", "z", "final"]
        .iter()
        .map(|tag| format!(r#"{{"type": "local", "tag": "{tag}"}}"#))
        .collect();
    let text = format!(
        r#"{{"dns": {{"servers": [{}], "rules": {rules}}}}}"#,
        servers_json.join(", ")
    );
    let dns: ours_dns_types::options::DNSOptions =
        ours_codec::section(text.as_bytes(), "dns").unwrap();
    let compiled = ours_mod_router::compile_dns(&dns.raw.rules, &HashMap::new()).unwrap();
    let servers: HashMap<String, Server> = transports
        .iter()
        .map(|transport| {
            (
                transport.tag.to_string(),
                Server::new(Arc::clone(transport) as Arc<dyn Transport>),
            )
        })
        .collect();
    let default = servers
        .get("final")
        .cloned()
        .unwrap_or_else(|| servers.values().next().unwrap().clone());
    let client = Client::new(ClientOptions {
        timeout: None,
        disable_cache: true,
        disable_expire: false,
        optimistic: None,
        cache_capacity: 0,
        client_subnet: None,
    });
    Router::new(
        servers,
        default,
        client,
        compiled,
        DomainStrategy::AsIs,
        false,
        Default::default(),
    )
}

fn address(response: &Message) -> IpAddr {
    assert_eq!(response.answers.len(), 1);
    response.answers[0].address().unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[tokio::test]
async fn legacy_rules_go_on_when_the_answer_fails_their_address_filter() {
    let x = fake("x", 0, RCODE_SUCCESS, Some("8.8.8.8"));
    let y = fake("y", 0, RCODE_SUCCESS, Some("10.0.0.1"));
    let last = fake("final", 0, RCODE_SUCCESS, Some("192.0.2.9"));
    // A domain condition next to the address one would let any answer through: they are one
    // group, either of which may match.
    let legacy =
        r#"[{"ip_is_private": true, "server": "x"}, {"ip_is_private": true, "server": "y"}]"#;
    let router = router(legacy, &[Arc::clone(&x), Arc::clone(&y), Arc::clone(&last)]);
    router.start().unwrap();
    let addresses = router
        .lookup(0, "race.example.org", None, None, &LookupOptions::default())
        .await
        .unwrap();
    assert!(addresses.contains(&ip("10.0.0.1")), "{addresses:?}");
    assert_eq!(
        (x.asked(), y.asked(), last.asked()),
        (2, 2, 0),
        "x was asked for both families and turned down"
    );

    let message = Message {
        id: 9,
        ..Message::query(Question::new(
            Name::parse("race.example.org").unwrap(),
            TYPE_A,
        ))
    };
    let response = router.exchange(0, &message, None).await.unwrap().unwrap();
    assert_eq!((response.id, address(&response)), (9, ip("10.0.0.1")));
}

#[tokio::test]
async fn reject_and_lookups_by_server() {
    let x = fake("x", 0, RCODE_SUCCESS, Some("192.0.2.1"));
    let last = fake("final", 0, RCODE_SUCCESS, Some("192.0.2.9"));
    let all = r#"[{"domain": "blocked.example", "action": "reject"},
                  {"domain": "dropped.example", "action": "reject", "method": "drop"},
                  {"domain_suffix": "example", "server": "x"}]"#;
    let router = router(all, &[Arc::clone(&x), Arc::clone(&last)]);
    router.start().unwrap();
    let ask = |name: &str| Message {
        id: 3,
        ..Message::query(Question::new(Name::parse(name).unwrap(), TYPE_A))
    };
    let refused = router
        .exchange(0, &ask("blocked.example"), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refused.rcode(), ours_mod_dns::message::RCODE_REFUSED);
    assert!(
        router
            .exchange(0, &ask("dropped.example"), None)
            .await
            .unwrap()
            .is_none(),
        "dropped: no answer at all"
    );
    assert_eq!(
        address(
            &router
                .exchange(0, &ask("other.example"), None)
                .await
                .unwrap()
                .unwrap()
        ),
        ip("192.0.2.1")
    );

    let error = router
        .lookup(0, "blocked.example", None, None, &LookupOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error, "lookup blocked.example: rejected (A, AAAA)");
    let by_server = LookupOptions {
        server: Some("final".to_string()),
        query: QueryOptions {
            strategy: DomainStrategy::IPv4Only,
            ..Default::default()
        },
    };
    assert_eq!(
        router
            .lookup(0, "blocked.example", None, None, &by_server)
            .await
            .unwrap(),
        [ip("192.0.2.9")]
    );
}

#[test]
fn an_explanation_asks_nobody() {
    let all = r#"[{"query_type": "AAAA", "action": "reject"},
                  {"domain_suffix": "example.org", "action": "route-options", "disable_cache": true},
                  {"domain_suffix": "example.org", "server": "y"}]"#;
    let y = fake("y", 0, RCODE_SUCCESS, Some("192.0.2.2"));
    let router = router(all, &[Arc::clone(&y)]);
    router.start().unwrap();
    let query = Query {
        domain: "race.example.org".to_string(),
        query_type: TYPE_A,
        ip_version: 4,
        ..Query::default()
    };
    let explained = router.explain(&query);
    let verdicts: Vec<bool> = explained.steps.iter().map(|step| step.matched).collect();
    assert_eq!(verdicts, [false, true, true]);
    assert_eq!(explained.decision, "server y (fake)");
    assert_eq!(
        (explained.rule, explained.upstream.as_deref()),
        (Some(2), Some("y"))
    );
    assert_eq!(y.asked(), 0, "nobody is asked");
}

/// A failed lookup names the rule that chose the server, the final server or the resolver, in
/// either mode.
#[tokio::test]
async fn a_failed_lookup_names_what_chose_the_server() {
    let failing = |tag| {
        Arc::new(Fake {
            failure: Some("no answer"),
            ..Arc::into_inner(fake(tag, 0, 0, None)).unwrap()
        })
    };
    let current = r#"[{"domain": "other.example", "action": "reject"},
                      {"domain": "ruled.example", "server": "x"}]"#;
    // An address condition puts the router in the legacy mode.
    let legacy = r#"[{"domain": "other.example", "ip_is_private": true, "server": "x"},
                     {"domain": "ruled.example", "server": "x"}]"#;
    let by = |server: &str| LookupOptions {
        server: Some(server.to_string()),
        ..Default::default()
    };
    for (mode, rules) in [("current", current), ("legacy", legacy)] {
        let router = router(rules, &[failing("x"), failing("final")]);
        router.start().unwrap();
        for (domain, options, outbound, expected) in [
            (
                "ruled.example",
                LookupOptions::default(),
                None,
                "dns rule[1]: dns/fake[x]: no answer (A, AAAA)",
            ),
            (
                "unruled.example",
                LookupOptions::default(),
                None,
                "dns.final: dns/fake[final]: no answer (A, AAAA)",
            ),
            (
                "ruled.example",
                by("x"),
                Some("proxy"),
                "dns resolver of proxy: dns/fake[x]: no answer (A, AAAA)",
            ),
            (
                "ruled.example",
                by("final"),
                Some("proxy"),
                "dns.final: dns/fake[final]: no answer (A, AAAA)",
            ),
        ] {
            let error = router
                .lookup(0, domain, None, outbound, &options)
                .await
                .unwrap_err();
            assert_eq!(
                error,
                format!("lookup {domain}: {expected}"),
                "{mode} {domain}"
            );
            let failure = Failure::of(&error).unwrap();
            let expected = (
                expected.starts_with("dns rule[1]").then_some(1),
                if expected.contains("[x]") {
                    "x"
                } else {
                    "final"
                },
            );
            assert_eq!((failure.rule, failure.upstream), expected, "{error}");
            assert_eq!(failure.error, "no answer (A, AAAA)");
        }
    }
    assert_eq!(Failure::of("lookup nx.example: NXDOMAIN"), None);
}
