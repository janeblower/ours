//! The DNS router walking its rules as sing-box 1.14.4 does: the cases of its
//! `dns/router_race_test.go` (evaluations asked at once, race rules decided by the first answer
//! that matches, speculative queries), and the legacy mode.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ours_api::BoxFuture;
use ours_api::options::DomainStrategy;
use ours_mod_dns::client::{Client, ClientOptions, QueryOptions, Server};
use ours_mod_dns::message::{RCODE_NAME_ERROR, RCODE_SUCCESS, TYPE_A};
use ours_mod_dns::router::{Outcome, Router};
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
    first: Mutex<Option<Instant>>,
}

fn fake(tag: &'static str, delay: u64, rcode: u16, address: Option<&str>) -> Arc<Fake> {
    Arc::new(Fake {
        tag,
        delay: Duration::from_millis(delay),
        rcode,
        address: address.map(|address| address.parse().unwrap()),
        failure: None,
        asked: AtomicUsize::new(0),
        first: Mutex::new(None),
    })
}

impl Fake {
    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    fn first(&self) -> Instant {
        self.first.lock().unwrap().expect("queried")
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
            self.first.lock().unwrap().get_or_insert_with(Instant::now);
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

/// A router over these servers, `final` the default, with the cache off as sing-box's
/// `raceTestRouter` has it. Not started: the race cases build their rules without the mode
/// checks, as sing-box's `raceTestRules` does.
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

/// sing-box's `raceTestExchange`.
async fn exchange(router: &Router) -> Result<Message, String> {
    let message = Message {
        id: 1,
        ..Message::query(Question::new(
            Name::parse("race.example.org").unwrap(),
            TYPE_A,
        ))
    };
    let query = Query {
        domain: "race.example.org".to_string(),
        query_type: TYPE_A,
        ..Query::default()
    };
    match router
        .exchange_with_rules(0, &query, &message, QueryOptions::default(), false)
        .await
    {
        Outcome::Response(response, _) => Ok(response),
        Outcome::Failed(error) => Err(error),
        Outcome::Rejected { .. } => Err("rejected".to_string()),
    }
}

fn address(response: &Message) -> IpAddr {
    assert_eq!(response.answers.len(), 1);
    response.answers[0].address().unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn evaluate(server: &str, tag: &str) -> String {
    format!(r#"{{"action": "evaluate", "server": "{server}", "tag": "{tag}"}}"#)
}

/// A respond rule bound to the evaluation `tag`, needing a successful answer.
fn respond(tag: &str, race: bool) -> String {
    let binding = if tag.is_empty() {
        "true".to_string()
    } else {
        format!(r#""{tag}""#)
    };
    format!(
        r#"{{"match_response": {binding}, "response_rcode": "NOERROR", "action": "respond", "race": {race}}}"#
    )
}

fn route(server: &str, speculative: bool) -> String {
    format!(r#"{{"action": "route", "server": "{server}", "speculative": {speculative}}}"#)
}

fn rules(rules: &[String]) -> String {
    format!("[{}]", rules.join(", "))
}

#[tokio::test]
async fn evaluations_go_out_at_once_and_a_failed_one_falls_through() {
    let x = Arc::new(Fake {
        failure: Some("context deadline exceeded"),
        ..Arc::into_inner(fake("x", 200, 0, None)).unwrap()
    });
    let y = fake("y", 10, RCODE_SUCCESS, Some("192.0.2.2"));
    let router = router(
        &rules(&[
            evaluate("x", "x"),
            evaluate("y", "y"),
            respond("x", false),
            respond("y", false),
        ]),
        &[Arc::clone(&x), Arc::clone(&y)],
    );
    let started = Instant::now();
    assert_eq!(address(&exchange(&router).await.unwrap()), ip("192.0.2.2"));
    assert_eq!((x.asked(), y.asked()), (1, 1));
    assert!(y.first() - x.first() < Duration::from_millis(100));
    assert!(started.elapsed() < Duration::from_millis(350));
}

#[tokio::test]
async fn the_fastest_race_rule_wins() {
    let x = fake("x", 500, RCODE_SUCCESS, Some("192.0.2.1"));
    let y = fake("y", 20, RCODE_SUCCESS, Some("192.0.2.2"));
    let router = router(
        &rules(&[
            evaluate("x", "x"),
            evaluate("y", "y"),
            respond("x", true),
            respond("y", true),
        ]),
        &[x, y],
    );
    let started = Instant::now();
    assert_eq!(address(&exchange(&router).await.unwrap()), ip("192.0.2.2"));
    assert!(started.elapsed() < Duration::from_millis(400));
}

#[tokio::test]
async fn an_answer_already_in_wins_over_an_earlier_armed_rule() {
    let x = fake("x", 200, RCODE_SUCCESS, Some("192.0.2.1"));
    let y = fake("y", 0, RCODE_SUCCESS, Some("192.0.2.2"));
    let router = router(
        &rules(&[
            evaluate("x", "x"),
            evaluate("y", "y"),
            respond("x", true),
            respond("y", true),
        ]),
        &[x, y],
    );
    let started = Instant::now();
    assert_eq!(address(&exchange(&router).await.unwrap()), ip("192.0.2.2"));
    assert!(started.elapsed() < Duration::from_millis(100));
}

#[tokio::test]
async fn a_race_rule_that_misses_lets_the_walk_go_on() {
    let x = fake("x", 100, RCODE_SUCCESS, Some("192.0.2.1"));
    let y = fake("y", 0, RCODE_NAME_ERROR, None);
    let router = router(
        &rules(&[
            evaluate("x", "x"),
            evaluate("y", "y"),
            respond("y", true),
            respond("x", true),
        ]),
        &[x, y],
    );
    let started = Instant::now();
    assert_eq!(address(&exchange(&router).await.unwrap()), ip("192.0.2.1"));
    assert!(started.elapsed() >= Duration::from_millis(90));
}

#[tokio::test]
async fn a_race_route_commits_once_its_answer_is_in() {
    let x = fake("x", 200, RCODE_SUCCESS, Some("192.0.2.1"));
    let y = fake("y", 0, RCODE_SUCCESS, Some("192.0.2.2"));
    let last = fake("final", 10, RCODE_SUCCESS, Some("192.0.2.9"));
    let race_route = r#"{"match_response": "y", "response_rcode": "NOERROR", "action": "route", "server": "final", "race": true}"#.to_string();
    let router = router(
        &rules(&[
            evaluate("x", "x"),
            evaluate("y", "y"),
            respond("x", true),
            race_route,
        ]),
        &[x, y, Arc::clone(&last)],
    );
    let started = Instant::now();
    assert_eq!(address(&exchange(&router).await.unwrap()), ip("192.0.2.9"));
    assert_eq!(last.asked(), 1);
    assert!(started.elapsed() < Duration::from_millis(100));
}

#[tokio::test]
async fn without_race_the_order_decides() {
    let x = fake("x", 200, RCODE_SUCCESS, Some("192.0.2.1"));
    let y = fake("y", 10, RCODE_SUCCESS, Some("192.0.2.2"));
    let router = router(
        &rules(&[
            evaluate("x", "x"),
            evaluate("y", "y"),
            respond("x", false),
            respond("y", false),
        ]),
        &[x, y],
    );
    assert_eq!(address(&exchange(&router).await.unwrap()), ip("192.0.2.1"));
}

#[tokio::test]
async fn a_pending_race_holds_back_the_default_server() {
    let hit = fake("x", 100, RCODE_SUCCESS, Some("192.0.2.1"));
    let last = fake("final", 10, RCODE_SUCCESS, Some("192.0.2.9"));
    let router_hit = router(
        &rules(&[evaluate("x", "x"), respond("x", true)]),
        &[hit, Arc::clone(&last)],
    );
    assert_eq!(
        address(&exchange(&router_hit).await.unwrap()),
        ip("192.0.2.1")
    );
    assert_eq!(last.asked(), 0);

    let miss = fake("x", 100, RCODE_NAME_ERROR, None);
    let last = fake("final", 10, RCODE_SUCCESS, Some("192.0.2.9"));
    let router_miss = router(
        &rules(&[evaluate("x", "x"), respond("x", true)]),
        &[miss, Arc::clone(&last)],
    );
    let started = Instant::now();
    assert_eq!(
        address(&exchange(&router_miss).await.unwrap()),
        ip("192.0.2.9")
    );
    assert_eq!(last.asked(), 1);
    assert!(last.first() - started >= Duration::from_millis(90));
}

#[tokio::test]
async fn a_speculative_route_is_asked_early_and_used_only_after_a_miss() {
    let miss = fake("x", 100, RCODE_NAME_ERROR, None);
    let last = fake("final", 10, RCODE_SUCCESS, Some("192.0.2.9"));
    let router_miss = router(
        &rules(&[evaluate("x", "x"), respond("x", true), route("final", true)]),
        &[miss, Arc::clone(&last)],
    );
    let started = Instant::now();
    assert_eq!(
        address(&exchange(&router_miss).await.unwrap()),
        ip("192.0.2.9")
    );
    assert_eq!(last.asked(), 1);
    assert!(last.first() - started < Duration::from_millis(90));
    assert!(started.elapsed() >= Duration::from_millis(90));

    let hit = fake("x", 100, RCODE_SUCCESS, Some("192.0.2.1"));
    let last = fake("final", 10, RCODE_SUCCESS, Some("192.0.2.9"));
    let router_hit = router(
        &rules(&[evaluate("x", "x"), respond("x", true), route("final", true)]),
        &[hit, Arc::clone(&last)],
    );
    assert_eq!(
        address(&exchange(&router_hit).await.unwrap()),
        ip("192.0.2.1")
    );
    assert_eq!(last.asked(), 1);
}

#[tokio::test]
async fn a_rule_without_race_waits_for_a_pending_race() {
    let hit = fake("x", 150, RCODE_SUCCESS, Some("192.0.2.1"));
    let y = fake("y", 10, RCODE_SUCCESS, Some("192.0.2.2"));
    let all = rules(&[
        evaluate("x", "x"),
        evaluate("y", "y"),
        respond("x", true),
        respond("y", false),
    ]);
    let started = Instant::now();
    assert_eq!(
        address(&exchange(&router(&all, &[hit, y])).await.unwrap()),
        ip("192.0.2.1")
    );
    assert!(started.elapsed() >= Duration::from_millis(140));

    let miss = fake("x", 150, RCODE_NAME_ERROR, None);
    let y = fake("y", 10, RCODE_SUCCESS, Some("192.0.2.2"));
    let started = Instant::now();
    assert_eq!(
        address(&exchange(&router(&all, &[miss, y])).await.unwrap()),
        ip("192.0.2.2")
    );
    assert!(started.elapsed() >= Duration::from_millis(140));
}

#[tokio::test]
async fn a_speculative_bound_route_is_asked_as_soon_as_it_matches() {
    let miss = fake("x", 100, RCODE_NAME_ERROR, None);
    let y = fake("y", 10, RCODE_SUCCESS, Some("192.0.2.2"));
    let last = fake("final", 10, RCODE_SUCCESS, Some("192.0.2.9"));
    let bound = r#"{"match_response": "y", "response_rcode": "NOERROR", "action": "route", "server": "final", "speculative": true}"#.to_string();
    let router = router(
        &rules(&[
            evaluate("x", "x"),
            evaluate("y", "y"),
            respond("x", true),
            bound,
        ]),
        &[miss, y, Arc::clone(&last)],
    );
    let started = Instant::now();
    assert_eq!(address(&exchange(&router).await.unwrap()), ip("192.0.2.9"));
    assert_eq!(last.asked(), 1);
    assert!(last.first() - started < Duration::from_millis(90));
    assert!(started.elapsed() >= Duration::from_millis(90));
}

#[tokio::test]
async fn a_race_rule_turning_its_answer_down_lets_the_other_win() {
    let x = fake("x", 10, RCODE_NAME_ERROR, None);
    let y = fake("y", 100, RCODE_SUCCESS, Some("192.0.2.2"));
    let router = router(
        &rules(&[
            evaluate("x", "x"),
            evaluate("y", "y"),
            respond("x", true),
            respond("y", true),
        ]),
        &[x, y],
    );
    assert_eq!(address(&exchange(&router).await.unwrap()), ip("192.0.2.2"));
}

#[tokio::test]
async fn a_logical_race_rule_is_judged_once_all_its_answers_are_in() {
    let logical = r#"{"type": "logical", "mode": "and", "rules": [
        {"match_response": true, "response_rcode": "NOERROR"},
        {"match_response": "y", "response_rcode": "NOERROR"}], "action": "respond", "race": true}"#
        .to_string();
    let all = rules(&[
        evaluate("x", ""),
        evaluate("y", "y"),
        evaluate("z", "z"),
        logical,
        respond("z", true),
    ]);

    let x = fake("x", 100, RCODE_SUCCESS, Some("192.0.2.1"));
    let y = fake("y", 10, RCODE_SUCCESS, Some("192.0.2.2"));
    let z = fake("z", 250, RCODE_SUCCESS, Some("192.0.2.3"));
    let started = Instant::now();
    assert_eq!(
        address(&exchange(&router(&all, &[x, y, z])).await.unwrap()),
        ip("192.0.2.1")
    );
    assert!(
        started.elapsed() >= Duration::from_millis(90)
            && started.elapsed() < Duration::from_millis(240)
    );

    let x = fake("x", 100, RCODE_NAME_ERROR, None);
    let y = fake("y", 10, RCODE_SUCCESS, Some("192.0.2.2"));
    let z = fake("z", 250, RCODE_SUCCESS, Some("192.0.2.3"));
    let started = Instant::now();
    assert_eq!(
        address(&exchange(&router(&all, &[x, y, z])).await.unwrap()),
        ip("192.0.2.3")
    );
    assert!(started.elapsed() >= Duration::from_millis(240));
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
async fn reject_predefined_and_lookups_by_server() {
    let x = fake("x", 0, RCODE_SUCCESS, Some("192.0.2.1"));
    let last = fake("final", 0, RCODE_SUCCESS, Some("192.0.2.9"));
    let all = r#"[{"domain": "blocked.example", "action": "reject"},
                  {"domain": "dropped.example", "action": "reject", "method": "drop"},
                  {"domain": "fixed.example", "action": "predefined", "answer": "*.example. IN A 192.0.2.77"},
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
    let fixed = router
        .exchange(0, &ask("fixed.example"), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fixed.answers[0].name.to_string(), "fixed.example.");
    assert_eq!(address(&fixed), ip("192.0.2.77"));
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
fn an_explanation_asks_nobody_and_leaves_answers_undecided() {
    let all = r#"[{"query_type": "AAAA", "action": "predefined"},
                  {"action": "evaluate", "server": "x"},
                  {"match_response": true, "ip_cidr": "10.0.0.0/8", "action": "respond"},
                  {"domain_suffix": "example.org", "server": "y"}]"#;
    let x = fake("x", 0, RCODE_SUCCESS, Some("10.0.0.1"));
    let y = fake("y", 0, RCODE_SUCCESS, Some("192.0.2.2"));
    let router = router(all, &[Arc::clone(&x), y]);
    router.start().unwrap();
    let query = Query {
        domain: "race.example.org".to_string(),
        query_type: TYPE_A,
        ip_version: 4,
        ..Query::default()
    };
    let explained = router.explain(&query);
    let verdicts: Vec<Option<bool>> = explained.steps.iter().map(|step| step.matched).collect();
    assert_eq!(verdicts, [Some(false), Some(true), None, Some(true)]);
    assert_eq!(
        explained.steps[2].why,
        "depends on the answer of the last evaluation"
    );
    assert_eq!(explained.decision, "server y (fake)");
    assert_eq!(x.asked(), 0, "nobody is asked");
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
        }
    }
}
