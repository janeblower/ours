//! A filter on client queries: asked before the cache, so a verdict that changes applies to
//! the next query without the cache flushed, and skipped for the upstreams that say so.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ours_api::BoxFuture;
use ours_api::options::DomainStrategy;
use ours_dns_types::filter::{Answered, Asked, Checked, Filter};
use ours_dns_types::options::SkipFilter;
use ours_mod_dns::client::{Client, ClientOptions, Server};
use ours_mod_dns::message::TYPE_A;
use ours_mod_dns::router::Router;
use ours_mod_dns::{Message, Name, Question, Transport, response};

struct Upstream {
    asked: AtomicUsize,
}

impl Transport for Upstream {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn tag(&self) -> &str {
        "up"
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            Ok(response::addresses(
                query.id,
                &query.questions[0],
                &[IpAddr::from([192, 0, 2, 1])],
                60,
            ))
        })
    }
}

/// Blocks while `block` is set; records each answer it sees as (upstream, skipped, cached).
#[derive(Default)]
struct Toggle {
    block: AtomicBool,
    checks: AtomicUsize,
    seen: Mutex<Vec<(String, bool, bool)>>,
}

impl Filter for Toggle {
    fn check(&self, asked: &Asked<'_>) -> Checked {
        self.checks.fetch_add(1, Ordering::SeqCst);
        let answer = self.block.load(Ordering::SeqCst).then(|| {
            response::addresses(
                asked.message.id,
                &asked.message.questions[0],
                &[IpAddr::from([0, 0, 0, 0])],
                10,
            )
        });
        Checked { answer, note: None }
    }

    fn answered(&self, asked: &Asked<'_>, _: Checked, _: Option<&mut Message>, how: &Answered<'_>) {
        self.seen
            .lock()
            .unwrap()
            .push((asked.upstream.to_string(), asked.skipped, how.cached));
    }
}

/// No rules, walked in the legacy mode.
struct Legacy(Arc<dyn ours_dns_types::rules::Rules>);

impl ours_dns_types::rules::Rules for Legacy {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn rule(&self, index: usize) -> &ours_dns_types::rules::Rule {
        self.0.rule(index)
    }
    fn matches(
        &self,
        index: usize,
        query: &ours_dns_types::rules::Query<'_>,
        why: Option<&mut String>,
    ) -> bool {
        self.0.matches(index, query, why)
    }
    fn pre_match(
        &self,
        index: usize,
        query: &ours_dns_types::rules::Query<'_>,
        why: Option<&mut String>,
    ) -> bool {
        self.0.pre_match(index, query, why)
    }
    fn with_address_limit(&self, index: usize) -> bool {
        self.0.with_address_limit(index)
    }
    fn match_address_limit(
        &self,
        index: usize,
        query: &ours_dns_types::rules::Query<'_>,
        response: &Message,
    ) -> bool {
        self.0.match_address_limit(index, query, response)
    }
    fn mode(&self) -> Result<ours_dns_types::rules::Mode, String> {
        Ok(ours_dns_types::rules::Mode {
            legacy: true,
            ..self.0.mode()?
        })
    }
}

fn router(skip: SkipFilter) -> (Router, Arc<Upstream>, Arc<Toggle>) {
    router_in(skip, false)
}

fn router_in(skip: SkipFilter, legacy: bool) -> (Router, Arc<Upstream>, Arc<Toggle>) {
    let upstream = Arc::new(Upstream {
        asked: AtomicUsize::new(0),
    });
    let server = Server::new(Arc::clone(&upstream) as _);
    let client = Client::new(ClientOptions {
        timeout: None,
        disable_cache: false,
        disable_expire: false,
        optimistic: None,
        cache_capacity: 0,
        client_subnet: None,
    });
    let mut rules = ours_dns_types::rules::no_rules(&[], &HashMap::new()).unwrap();
    if legacy {
        rules = Arc::new(Legacy(rules));
    }
    let router = Router::new(
        HashMap::from([("up".to_string(), server.clone())]),
        server,
        client,
        rules,
        DomainStrategy::AsIs,
        false,
        skip,
    );
    let toggle = Arc::new(Toggle::default());
    router.set_filter(Some(Arc::clone(&toggle) as _));
    router.start().unwrap();
    (router, upstream, toggle)
}

fn query(name: &str, id: u16) -> Message {
    Message {
        id,
        ..Message::query(Question::new(Name::parse(name).unwrap(), TYPE_A))
    }
}

async fn ask(router: &Router, id: u16) -> IpAddr {
    router
        .exchange(0, &query("ads.example", id), None)
        .await
        .unwrap()
        .unwrap()
        .addresses()[0]
}

#[tokio::test]
async fn a_block_answers_before_the_cache_and_the_cache_keeps_the_upstream_answer() {
    let (router, upstream, toggle) = router(SkipFilter::default());
    toggle.block.store(true, Ordering::SeqCst);
    assert_eq!(ask(&router, 1).await, IpAddr::from([0, 0, 0, 0]));
    assert_eq!(
        upstream.asked.load(Ordering::SeqCst),
        0,
        "a blocked name never reaches the upstream"
    );

    toggle.block.store(false, Ordering::SeqCst);
    assert_eq!(ask(&router, 2).await, IpAddr::from([192, 0, 2, 1]));
    toggle.block.store(true, Ordering::SeqCst);
    assert_eq!(
        ask(&router, 3).await,
        IpAddr::from([0, 0, 0, 0]),
        "blocking again needs no cache flush"
    );
    toggle.block.store(false, Ordering::SeqCst);
    assert_eq!(ask(&router, 4).await, IpAddr::from([192, 0, 2, 1]));
    assert_eq!(
        upstream.asked.load(Ordering::SeqCst),
        1,
        "the cached answer serves once unblocked"
    );
    let seen = toggle.seen.lock().unwrap().clone();
    assert_eq!(
        seen.iter()
            .map(|(_, _, cached)| *cached)
            .collect::<Vec<_>>(),
        [false, false, false, true]
    );
    assert!(
        seen.iter()
            .all(|(upstream, skipped, _)| upstream == "up" && !skipped),
        "{seen:?}"
    );
}

#[tokio::test]
async fn an_upstream_that_skips_the_filter_is_asked_unchecked() {
    let (router, upstream, toggle) = router(SkipFilter {
        upstreams: vec!["up".into()],
        rules: Vec::new(),
    });
    toggle.block.store(true, Ordering::SeqCst);
    assert_eq!(ask(&router, 1).await, IpAddr::from([192, 0, 2, 1]));
    assert_eq!(
        (
            upstream.asked.load(Ordering::SeqCst),
            toggle.checks.load(Ordering::SeqCst)
        ),
        (1, 0)
    );
    assert_eq!(
        toggle.seen.lock().unwrap().as_slice(),
        [("up".to_string(), true, false)]
    );
}

#[tokio::test]
async fn the_legacy_mode_blocks_before_the_upstream_too() {
    let (router, upstream, toggle) = router_in(SkipFilter::default(), true);
    toggle.block.store(true, Ordering::SeqCst);
    assert_eq!(ask(&router, 1).await, IpAddr::from([0, 0, 0, 0]));
    assert_eq!(
        upstream.asked.load(Ordering::SeqCst),
        0,
        "a blocked name never reaches the upstream"
    );
}
