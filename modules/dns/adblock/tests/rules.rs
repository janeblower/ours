//! Lists in each format, and how their rules decide a name: AdGuard Home's precedence of
//! important rules, exceptions, rewrites and blocks, `$badfilter`, `$client`, `$dnstype`, and
//! answers checked by their CNAME targets and addresses.

use std::net::IpAddr;
use std::sync::Arc;

use ours_dns_types::message::{
    CLASS_INET, Message, Name, Question, RCODE_NAME_ERROR, Record, TYPE_A, TYPE_AAAA, TYPE_CNAME,
    TYPE_TXT,
};
use ours_mod_adblock::engine::{self, Active, Engine, Verdict};
use ours_mod_adblock::list::Compiled;
use ours_mod_adblock::rules::{self, Warning};
use ours_mod_adblock::syntax::{BlockResponse, Options};

fn engine(lists: &[(&str, bool, &str)]) -> Engine {
    engine_with(Options::default(), lists)
}

fn engine_with(options: Options, lists: &[(&str, bool, &str)]) -> Engine {
    let lists = lists
        .iter()
        .map(|(name, allow, content)| Active {
            name: (*name).into(),
            allow: *allow,
            compiled: Arc::new(Compiled::compile(content.as_bytes().to_vec(), *allow)),
        })
        .collect();
    Engine::new(Arc::new(options), lists)
}

/// The verdict as `kind rule @list`, or `pass`.
fn decide(engine: &Engine, domain: &str, qtype: u16) -> String {
    let named = |kind: &str, hit: &ours_mod_adblock::list::Hit| {
        format!("{kind} {} @{}", hit.text, engine.lists[hit.list].name)
    };
    match engine.verdict(domain, qtype, Some("192.168.1.10".parse().unwrap()), None) {
        Verdict::Pass => "pass".into(),
        Verdict::Allow(hit) => named("allow", &hit),
        Verdict::Block(hit) => named("block", &hit),
        Verdict::Rewrite(hit, _) => named("rewrite", &hit),
    }
}

#[test]
fn each_format_reads_with_warnings_by_line() {
    let parsed = rules::parse(
        b"! AdGuard\n||ads.example^\n0.0.0.0 tracker.example # hosts\n127.0.0.1 localhost\nplain.example\nexample.org##.banner\n||x.example^$csp=script-src\n||y.example^$dnstype=BOGUS\n/(unclosed/\n".to_vec(),
        false,
    );
    assert_eq!(
        parsed.split_keys().count(),
        3,
        "||ads, hosts entry, plain domain"
    );
    assert_eq!(
        parsed.warnings,
        [
            Warning { line: 7, text: "modifier $csp is not for DNS, rule skipped".into() },
            Warning { line: 8, text: "$dnstype: unknown type `BOGUS`".into() },
            Warning { line: 9, text: "bad regular expression: regex parse error:\n    (unclosed\n    ^\nerror: unclosed group".into() },
        ]
    );
    assert_eq!(parsed.skipped, 4, "three warnings and the cosmetic rule");
}

/// Keys are written over the text they come from; the last line's has no newline to grow into.
#[test]
fn a_key_longer_than_its_line_is_kept() {
    let parsed = rules::parse(
        b"one.example\n0.0.0.0 a.example b.example\ntwo.example".to_vec(),
        false,
    );
    assert_eq!(
        parsed.keys,
        b"elpmaxe.eno\x01elpmaxe.a\x01elpmaxe.b\x01elpmaxe.owt\x01"
    );
}

#[test]
fn hosts_and_plain_domains_match_exactly_and_adguard_suffixes_match_subdomains() {
    let engine = engine(&[
        ("hosts", false, "0.0.0.0 tracker.example\nplain.example\n"),
        ("adguard", false, "||ads.example^\n"),
    ]);
    assert_eq!(
        decide(&engine, "tracker.example", TYPE_A),
        "block |tracker.example^ @hosts"
    );
    assert_eq!(decide(&engine, "sub.tracker.example", TYPE_A), "pass");
    assert_eq!(
        decide(&engine, "plain.example", TYPE_A),
        "block |plain.example^ @hosts"
    );
    assert_eq!(decide(&engine, "x.plain.example", TYPE_A), "pass");
    assert_eq!(
        decide(&engine, "ads.example", TYPE_A),
        "block ||ads.example^ @adguard"
    );
    assert_eq!(
        decide(&engine, "a.b.ads.example", TYPE_A),
        "block ||ads.example^ @adguard"
    );
    assert_eq!(decide(&engine, "xads.example", TYPE_A), "pass");
}

#[test]
fn a_hosts_address_that_is_not_null_answers_the_name() {
    let engine = engine(&[("hosts", false, "192.168.1.5 nas.lan\n")]);
    assert_eq!(
        decide(&engine, "nas.lan", TYPE_A),
        "rewrite 192.168.1.5 nas.lan @hosts"
    );
    assert_eq!(decide(&engine, "nas.lan", TYPE_AAAA), "pass");
}

#[test]
fn precedence_is_important_exceptions_then_important_then_exceptions_then_blocks() {
    let engine = engine(&[(
        "list",
        false,
        "||a.example^\n@@||a.example^\n||b.example^$important\n@@||b.example^\n||c.example^$important\n@@||c.example^$important\n",
    )]);
    assert_eq!(
        decide(&engine, "x.a.example", TYPE_A),
        "allow @@||a.example^ @list"
    );
    assert_eq!(
        decide(&engine, "b.example", TYPE_A),
        "block ||b.example^$important @list"
    );
    assert_eq!(
        decide(&engine, "c.example", TYPE_A),
        "allow @@||c.example^$important @list"
    );
}

#[test]
fn an_allow_list_lifts_blocks_of_every_list() {
    let engine = engine(&[
        ("ads", false, "||cdn.example^\n"),
        ("fp", true, "||ok.cdn.example^\n"),
    ]);
    assert_eq!(
        decide(&engine, "ok.cdn.example", TYPE_A),
        "allow @@||ok.cdn.example^ @fp"
    );
    assert_eq!(
        decide(&engine, "bad.cdn.example", TYPE_A),
        "block ||cdn.example^ @ads"
    );
}

#[test]
fn badfilter_disables_the_rule_it_names_in_any_list() {
    let engine = engine(&[
        ("ads", false, "||a.example^\n/^track/\n||b.example^\n"),
        (
            "fixes",
            false,
            "||a.example^$badfilter\n/^track/$badfilter\n",
        ),
    ]);
    assert_eq!(decide(&engine, "a.example", TYPE_A), "pass");
    assert_eq!(decide(&engine, "tracker.example", TYPE_A), "pass");
    assert_eq!(
        decide(&engine, "b.example", TYPE_A),
        "block ||b.example^ @ads"
    );
}

#[test]
fn dnstype_and_client_narrow_rules() {
    let engine = engine(&[(
        "list",
        false,
        "||v6.example^$dnstype=AAAA\n||here.example^$client=192.168.1.0/24\n||there.example^$client=10.0.0.0/8\n",
    )]);
    assert_eq!(decide(&engine, "v6.example", TYPE_A), "pass");
    assert_eq!(
        decide(&engine, "v6.example", TYPE_AAAA),
        "block ||v6.example^$dnstype=AAAA @list"
    );
    assert_eq!(
        decide(&engine, "here.example", TYPE_A),
        "block ||here.example^$client=192.168.1.0/24 @list"
    );
    assert_eq!(decide(&engine, "there.example", TYPE_A), "pass");
}

#[test]
fn rewrites_answer_unless_an_exception_lifts_them() {
    let engine = engine(&[(
        "list",
        false,
        "||r.example^$dnsrewrite=1.2.3.4\n||r.example^$dnsrewrite=NOERROR;A;5.6.7.8\n||gone.example^$dnsrewrite=NXDOMAIN\n||lifted.example^$dnsrewrite=1.1.1.1\n@@||lifted.example^$dnsrewrite\n",
    )]);
    let query = |name: &str, qtype| Message {
        id: 7,
        ..Message::query(Question::new(Name::parse(name).unwrap(), qtype))
    };
    let Verdict::Rewrite(_, rewrites) = engine.verdict("r.example", TYPE_A, None, None) else {
        panic!("r.example is rewritten")
    };
    let answer = engine::rewritten(&query("r.example", TYPE_A), &rewrites, 10);
    assert_eq!(
        answer.addresses(),
        [
            "1.2.3.4".parse::<IpAddr>().unwrap(),
            "5.6.7.8".parse().unwrap()
        ]
    );
    let Verdict::Rewrite(_, rewrites) = engine.verdict("gone.example", TYPE_A, None, None) else {
        panic!("gone.example is rewritten")
    };
    assert_eq!(
        engine::rewritten(&query("gone.example", TYPE_A), &rewrites, 10).rcode(),
        RCODE_NAME_ERROR
    );
    assert_eq!(decide(&engine, "lifted.example", TYPE_A), "pass");
}

#[test]
fn a_blocked_query_gets_the_configured_answer() {
    let query = |qtype| Message {
        id: 9,
        ..Message::query(Question::new(Name::parse("ads.example").unwrap(), qtype))
    };
    let null = engine(&[]);
    assert_eq!(
        null.blocked(&query(TYPE_A)).addresses(),
        ["0.0.0.0".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        null.blocked(&query(TYPE_AAAA)).addresses(),
        ["::".parse::<IpAddr>().unwrap()]
    );
    assert!(null.blocked(&query(TYPE_TXT)).answers.is_empty());
    let mut options = Options::default();
    options.block_response = BlockResponse::NxDomain;
    assert_eq!(
        engine_with(options, &[]).blocked(&query(TYPE_A)).rcode(),
        RCODE_NAME_ERROR
    );
    let mut options = Options::default();
    options.block_response = BlockResponse::Addresses(vec!["192.0.2.1".parse().unwrap()]);
    options.blocked_ttl = 77;
    let custom = engine_with(options, &[]).blocked(&query(TYPE_A));
    assert_eq!(
        (custom.addresses(), custom.answers[0].ttl),
        (vec!["192.0.2.1".parse::<IpAddr>().unwrap()], 77)
    );
}

#[test]
fn an_answer_leads_to_its_cname_targets_and_addresses() {
    let mut response = Message::query(Question::new(Name::parse("news.example").unwrap(), TYPE_A));
    let target = Name::parse("Track.AdNet.example").unwrap();
    response.answers.push(Record {
        name: Name::parse("news.example").unwrap(),
        rtype: TYPE_CNAME,
        class: CLASS_INET,
        ttl: 60,
        data: target.wire().to_vec(),
    });
    response.answers.push(Record {
        name: target,
        rtype: TYPE_A,
        class: CLASS_INET,
        ttl: 60,
        data: vec![203, 0, 113, 7],
    });
    let targets = engine::answer_targets(&response);
    assert_eq!(
        targets,
        [
            ("track.adnet.example".to_string(), TYPE_CNAME),
            ("203.0.113.7".to_string(), TYPE_A)
        ]
    );
    let engine = engine(&[(
        "list",
        false,
        "||adnet.example^\n||203.0.113.7^\n||cname-ok.example^$dnstype=~CNAME\n",
    )]);
    assert_eq!(
        decide(&engine, "track.adnet.example", TYPE_CNAME),
        "block ||adnet.example^ @list"
    );
    assert_eq!(
        decide(&engine, "203.0.113.7", TYPE_A),
        "block ||203.0.113.7^ @list"
    );
    assert_eq!(decide(&engine, "x.cname-ok.example", TYPE_CNAME), "pass");
}

/// The AdGuard rules of a binary rule-set decide as sing-box's own matcher does, the exception
/// aside, which sing-box does not tell from a block.
#[test]
fn a_binary_rule_set_reads_into_rules() {
    let content = include_bytes!("../../../../libs/srs/tests/data/adguard.srs");
    let compiled = Arc::new(Compiled::compile(content.to_vec(), false));
    let engine = Engine::new(
        Arc::new(Options::default()),
        vec![Active {
            name: "srs".into(),
            allow: false,
            compiled,
        }],
    );
    let hosts = [
        "ads.example",
        "x.ads.example",
        "xads.example",
        "start.example",
        "x.start.example",
        "middle.example",
        "amiddle.x",
        "a.wild.example",
        "wild.example",
        "a.b.wild.example",
        "tracker.example",
        "x.tracking.example",
        "end.example",
        "end.examplex",
        "x.end.example.com",
        "bare.example",
        "x.bare.example",
        "allowed.example",
        "other.example",
    ];
    let blocked: Vec<&str> = hosts
        .into_iter()
        .filter(|host| matches!(engine.verdict(host, TYPE_A, None, None), Verdict::Block(_)))
        .collect();
    assert_eq!(
        blocked,
        [
            "ads.example",
            "x.ads.example",
            "start.example",
            "middle.example",
            "amiddle.x",
            "a.wild.example",
            "a.b.wild.example",
            "tracker.example",
            "x.tracking.example",
            "end.example",
            "end.examplex",
            "x.end.example.com",
            "bare.example",
            "x.bare.example",
        ]
    );
    assert!(matches!(
        engine.verdict("allowed.example", TYPE_A, None, None),
        Verdict::Allow(_)
    ));
}
