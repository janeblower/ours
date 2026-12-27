//! The cache in front of a server: what is kept and for how long, the same question asked once
//! at a time, stale answers served while asked again, and the query options.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ours_api::BoxFuture;
use ours_api::options::DomainStrategy;
use ours_mod_dns::client::{Client, ClientOptions, Error, QueryOptions, Server, Subnet};
use ours_mod_dns::message::{RCODE_SERVER_FAILURE, TYPE_A, TYPE_AAAA, TYPE_OPT};
use ours_mod_dns::{Message, Name, Question, Record, Transport, response};

/// Answers with 192.0.2.<n> or 2001:db8::<n> for the n-th query, TTL as set; records what it
/// was sent.
struct Counting {
    asked: AtomicUsize,
    ttl: Mutex<u32>,
    rcode: Mutex<u16>,
    delay: Duration,
    sent: Mutex<Vec<Message>>,
}

impl Counting {
    fn new(ttl: u32) -> Arc<Counting> {
        Arc::new(Counting {
            asked: AtomicUsize::new(0),
            ttl: Mutex::new(ttl),
            rcode: Mutex::new(0),
            delay: Duration::ZERO,
            sent: Mutex::default(),
        })
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl Transport for Counting {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn tag(&self) -> &str {
        "test"
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            self.sent.lock().unwrap().push(query.clone());
            let n = self.asked.fetch_add(1, Ordering::SeqCst) as u8 + 1;
            let address = if query.questions[0].qtype == TYPE_A {
                IpAddr::from([192, 0, 2, n])
            } else {
                format!("2001:db8::{n}").parse().unwrap()
            };
            let mut reply = response::addresses(
                query.id,
                &query.questions[0],
                &[address],
                *self.ttl.lock().unwrap(),
            );
            reply.set_rcode(*self.rcode.lock().unwrap());
            Ok(reply)
        })
    }
}

fn client(optimistic: Option<Duration>) -> Arc<Client> {
    Client::new(ClientOptions {
        timeout: None,
        disable_cache: false,
        disable_expire: false,
        optimistic,
        cache_capacity: 0,
        client_subnet: None,
    })
}

fn query(name: &str, qtype: u16, id: u16) -> Message {
    Message {
        id,
        ..Message::query(Question::new(Name::parse(name).unwrap(), qtype))
    }
}

fn first(response: &Message) -> IpAddr {
    response.addresses()[0]
}

#[tokio::test]
async fn answers_are_kept_for_their_ttl() {
    let transport = Counting::new(60);
    let server = Server::new(Arc::clone(&transport) as _);
    let client = client(None);
    let options = QueryOptions::default();
    let fresh = client
        .exchange(0, &server, &query("a.example", TYPE_A, 1), &options, None)
        .await
        .unwrap();
    let cached = client
        .exchange(0, &server, &query("a.example", TYPE_A, 2), &options, None)
        .await
        .unwrap();
    assert_eq!((fresh.id, cached.id), (1, 2));
    assert_eq!(first(&fresh), first(&cached));
    assert!(cached.answers[0].ttl <= 60);
    assert_eq!(transport.asked(), 1);
    client
        .exchange(
            0,
            &server,
            &query("a.example", TYPE_AAAA, 3),
            &options,
            None,
        )
        .await
        .unwrap();
    client
        .exchange(
            0,
            &server,
            &query("a.example", TYPE_A, 3),
            &QueryOptions {
                disable_cache: true,
                ..options.clone()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        transport.asked(),
        3,
        "another type and a query that skips the cache are asked"
    );
    let other = Server::new(Arc::clone(&transport) as _);
    client
        .exchange(0, &other, &query("a.example", TYPE_A, 4), &options, None)
        .await
        .unwrap();
    assert_eq!(transport.asked(), 4, "another server is asked");
}

#[tokio::test]
async fn a_name_in_another_case_is_answered_from_the_cache_in_its_own() {
    let transport = Counting::new(60);
    let server = Server::new(Arc::clone(&transport) as _);
    let client = client(None);
    let options = QueryOptions::default();
    let fresh = client
        .exchange(0, &server, &query("a.example", TYPE_A, 1), &options, None)
        .await
        .unwrap();
    let cached = client
        .exchange(0, &server, &query("A.eXample", TYPE_A, 2), &options, None)
        .await
        .unwrap();
    assert_eq!(transport.asked(), 1, "the other case was asked upstream");
    assert_eq!(first(&fresh), first(&cached));
    assert_eq!(
        (
            cached.questions[0].name.to_string(),
            cached.answers[0].name.to_string()
        ),
        ("A.eXample.".to_string(), "A.eXample.".to_string())
    );
}

/// Answers every query with an OPT record, as an EDNS server does.
struct Edns;

impl Transport for Edns {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn tag(&self) -> &str {
        "edns"
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(async move {
            let mut reply = response::addresses(
                query.id,
                &query.questions[0],
                &[IpAddr::from([192, 0, 2, 1])],
                60,
            );
            reply.additionals.push(Record::opt(1232));
            Ok(reply)
        })
    }
}

#[tokio::test]
async fn a_cached_answer_carries_no_edns_to_a_query_without() {
    let server = Server::new(Arc::new(Edns));
    let client = client(None);
    let options = QueryOptions::default();
    for id in [1, 2] {
        let answer = client
            .exchange(0, &server, &query("a.example", TYPE_A, id), &options, None)
            .await
            .unwrap();
        assert!(answer.edns().is_none(), "answer {id}: {answer:?}");
    }
}

/// What a query asks for beside its question is not in the cache's key, so such a query is never
/// answered from there: a cached answer has no signatures for one that wants them.
#[tokio::test]
async fn a_query_that_asks_for_more_is_not_answered_from_the_cache() {
    let opt = |ttl, data: &[u8]| Record {
        ttl,
        data: data.to_vec(),
        ..Record::opt(1232)
    };
    let question = query("edns.example", TYPE_A, 1).questions.remove(0);
    let address = Record {
        name: question.name.clone(),
        rtype: TYPE_A,
        class: 1,
        ttl: 0,
        data: vec![192, 0, 2, 77],
    };
    let asking = |change: &dyn Fn(&mut Message)| {
        let mut query = query("edns.example", TYPE_A, 1);
        change(&mut query);
        query
    };
    for (what, query, asked) in [
        ("nothing", asking(&|_| {}), 1),
        (
            "a size",
            asking(&|query| query.additionals.push(opt(0, &[]))),
            1,
        ),
        (
            "DNSSEC",
            asking(&|query| query.additionals.push(opt(0x8000, &[]))),
            2,
        ),
        (
            "a cookie",
            asking(&|query| query.additionals.push(opt(0, &[0, 10, 0, 2, 1, 2]))),
            2,
        ),
        (
            "two OPT records",
            asking(&|query| query.additionals.extend([opt(0, &[]), opt(0, &[])])),
            2,
        ),
        (
            "a record that is no OPT",
            asking(&|query| query.additionals.push(address.clone())),
            2,
        ),
        (
            "two questions",
            asking(&|query| query.questions.push(question.clone())),
            2,
        ),
        (
            "an update",
            asking(&|query| query.authorities.push(address.clone())),
            2,
        ),
    ] {
        let transport = Counting::new(60);
        let server = Server::new(Arc::clone(&transport) as _);
        let client = client(None);
        for _ in 0..2 {
            client
                .exchange(0, &server, &query, &QueryOptions::default(), None)
                .await
                .unwrap();
        }
        assert_eq!(transport.asked(), asked, "{what}");
    }
}

/// A server whose answers depend on the network the host is on.
struct Networked {
    inner: Arc<Counting>,
    network: Mutex<String>,
}

impl Transport for Networked {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn tag(&self) -> &str {
        "networked"
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        self.inner.exchange(query)
    }

    fn environment(&self) -> Vec<String> {
        vec![self.network.lock().unwrap().clone()]
    }
}

#[tokio::test]
async fn an_answer_is_kept_until_the_network_changes_or_the_cache_is_cleared() {
    let transport = Arc::new(Networked {
        inner: Counting::new(60),
        network: Mutex::new("home".into()),
    });
    let server = Server::new(Arc::clone(&transport) as _);
    let client = client(None);
    let ask = async || {
        let (query, options) = (query("printer.example", TYPE_A, 1), QueryOptions::default());
        let answer = client.exchange(0, &server, &query, &options, None);
        first(&answer.await.unwrap())
    };
    let nth = |n: u8| IpAddr::from([192, 0, 2, n]);
    assert_eq!((ask().await, ask().await), (nth(1), nth(1)));
    *transport.network.lock().unwrap() = "work".into();
    assert_eq!((ask().await, ask().await), (nth(2), nth(2)), "at work");
    *transport.network.lock().unwrap() = "home".into();
    assert_eq!(ask().await, nth(1), "back at home");
    client.clear();
    assert_eq!((ask().await, ask().await), (nth(3), nth(3)), "cleared");
}

/// An answer asked for on one network and come on another belongs to neither.
#[tokio::test]
async fn an_answer_that_comes_after_the_network_changed_is_not_kept() {
    let transport = Arc::new(Networked {
        inner: Arc::new(Counting {
            delay: Duration::from_millis(10),
            ..Arc::into_inner(Counting::new(60)).unwrap()
        }),
        network: Mutex::new("home".into()),
    });
    let server = Server::new(Arc::clone(&transport) as _);
    let client = client(None);
    let (query, options) = (query("move.example", TYPE_A, 1), QueryOptions::default());
    let (answer, ()) = tokio::join!(client.exchange(0, &server, &query, &options, None), async {
        *transport.network.lock().unwrap() = "work".into()
    });
    assert_eq!(first(&answer.unwrap()), IpAddr::from([192, 0, 2, 1]));
    for network in ["work", "home"] {
        *transport.network.lock().unwrap() = network.into();
        let before = transport.inner.asked();
        client
            .exchange(0, &server, &query, &options, None)
            .await
            .unwrap();
        assert_eq!(transport.inner.asked(), before + 1, "at {network}");
    }
}

#[tokio::test]
async fn failures_and_zero_ttls_are_not_kept() {
    let transport = Counting::new(0);
    let server = Server::new(Arc::clone(&transport) as _);
    let client = client(None);
    for _ in 0..2 {
        client
            .exchange(
                0,
                &server,
                &query("zero.example", TYPE_A, 1),
                &QueryOptions::default(),
                None,
            )
            .await
            .unwrap();
    }
    *transport.ttl.lock().unwrap() = 60;
    *transport.rcode.lock().unwrap() = RCODE_SERVER_FAILURE;
    for _ in 0..2 {
        let response = client
            .exchange(
                0,
                &server,
                &query("fail.example", TYPE_A, 1),
                &QueryOptions::default(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(response.rcode(), RCODE_SERVER_FAILURE);
    }
    assert_eq!(transport.asked(), 4);
}

#[tokio::test]
async fn the_same_question_is_asked_once_at_a_time() {
    let transport = Arc::new(Counting {
        delay: Duration::from_millis(50),
        ..Arc::into_inner(Counting::new(60)).unwrap()
    });
    let server = Server::new(Arc::clone(&transport) as _);
    let client = client(None);
    let options = QueryOptions::default();
    let asks: Vec<_> = (0..5)
        .map(|id| {
            let (client, server, options) = (Arc::clone(&client), server.clone(), options.clone());
            ours_api::task::spawn(async move {
                client
                    .exchange(
                        0,
                        &server,
                        &query("same.example", TYPE_A, id),
                        &options,
                        None,
                    )
                    .await
                    .unwrap()
            })
        })
        .collect();
    for (id, ask) in asks.into_iter().enumerate() {
        let response = ask.await.unwrap();
        assert_eq!(
            (response.id, first(&response)),
            (id as u16, IpAddr::from([192, 0, 2, 1]))
        );
    }
    assert_eq!(transport.asked(), 1);
}

#[tokio::test]
async fn stale_answers_are_served_while_asked_again() {
    let transport = Counting::new(1);
    let server = Server::new(Arc::clone(&transport) as _);
    let client = client(Some(Duration::from_secs(60)));
    let options = QueryOptions::default();
    client
        .exchange(
            0,
            &server,
            &query("stale.example", TYPE_A, 1),
            &options,
            None,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let stale = client
        .exchange(
            0,
            &server,
            &query("stale.example", TYPE_A, 2),
            &options,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        (first(&stale), stale.answers[0].ttl),
        (IpAddr::from([192, 0, 2, 1]), 1)
    );
    for _ in 0..200 {
        if transport.asked() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(transport.asked(), 2, "refreshed in the background");
    let refreshed = client
        .exchange(
            0,
            &server,
            &query("stale.example", TYPE_A, 3),
            &options,
            None,
        )
        .await
        .unwrap();
    assert_eq!(first(&refreshed), IpAddr::from([192, 0, 2, 2]));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let fresh = client
        .exchange(
            0,
            &server,
            &query("stale.example", TYPE_A, 4),
            &QueryOptions {
                disable_optimistic_cache: true,
                ..options
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        first(&fresh),
        IpAddr::from([192, 0, 2, 3]),
        "asked, not served stale"
    );
}

#[tokio::test]
async fn options_shape_the_query_and_the_answer() {
    let transport = Counting::new(60);
    let server = Server::new(Arc::clone(&transport) as _);
    let client = client(None);
    let rejected = client
        .exchange(
            0,
            &server,
            &query("v6.example", TYPE_A, 1),
            &QueryOptions {
                strategy: DomainStrategy::IPv6Only,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(rejected.answers.is_empty() && rejected.rcode() == 0);
    assert_eq!(transport.asked(), 0);

    let rewritten = client
        .exchange(
            0,
            &server,
            &query("ttl.example", TYPE_A, 1),
            &QueryOptions {
                rewrite_ttl: Some(5),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(rewritten.answers[0].ttl, 5);

    let subnet = Subnet {
        addr: "198.51.100.0".parse().unwrap(),
        bits: 24,
    };
    let with_subnet = QueryOptions {
        client_subnet: Some(subnet),
        ..Default::default()
    };
    client
        .exchange(
            0,
            &server,
            &query("ecs.example", TYPE_A, 1),
            &with_subnet,
            None,
        )
        .await
        .unwrap();
    let sent = transport.sent.lock().unwrap().last().cloned().unwrap();
    assert_eq!(Subnet::of(&sent), Some(subnet));
    client
        .exchange(
            0,
            &server,
            &query("ecs.example", TYPE_A, 1),
            &QueryOptions::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(transport.asked(), 3, "a subnet keys the cache apart");

    let mut with_edns = query("edns.example", TYPE_A, 9);
    with_edns.additionals.push(Record::opt(1232));
    let response = client
        .exchange(0, &server, &with_edns, &QueryOptions::default(), None)
        .await
        .unwrap();
    assert!(
        response
            .additionals
            .iter()
            .all(|record| record.rtype != TYPE_OPT)
    );
}

#[tokio::test]
async fn lookups_join_both_families() {
    let transport = Counting::new(60);
    let server = Server::new(Arc::clone(&transport) as _);
    let client = client(None);
    let prefer6 = QueryOptions {
        strategy: DomainStrategy::PreferIPv6,
        ..Default::default()
    };
    let addresses = client
        .lookup(0, &server, "both.example", &prefer6, None)
        .await
        .unwrap();
    assert_eq!(addresses.len(), 2);
    assert!(addresses[0].is_ipv6() && addresses[1].is_ipv4());
    let only4 = QueryOptions {
        strategy: DomainStrategy::IPv4Only,
        ..Default::default()
    };
    assert!(
        client
            .lookup(0, &server, "both.example", &only4, None)
            .await
            .unwrap()
            .iter()
            .all(IpAddr::is_ipv4)
    );
    assert_eq!(
        transport.asked(),
        2,
        "the second lookup came from the cache"
    );

    *transport.rcode.lock().unwrap() = RCODE_SERVER_FAILURE;
    let error = client
        .lookup(0, &server, "fail.example", &QueryOptions::default(), None)
        .await
        .unwrap_err();
    assert_eq!(error, Error::Failed("SERVFAIL (A, AAAA)".to_string()));
}
