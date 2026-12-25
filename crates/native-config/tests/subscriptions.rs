//! Subscriptions in the loader: names, filters, patches, groups that select their servers, and
//! references that only a group may make.

use crate::common;

use std::collections::HashMap;

use ours_codec::Encode;
use std::sync::{Arc, Mutex};

use ours_mod_subscriptions::config::{
    Imported, Reads, Report, Servers, Source, Subscription, Subscriptions,
};

/// What the subscriptions of a test hold, and what the load reported back about each.
#[derive(Default)]
struct Held {
    servers: HashMap<String, Vec<Imported>>,
    groups: Mutex<HashMap<String, Vec<ours_mod_subscriptions::Group>>>,
    reports: Mutex<Vec<Report>>,
}

impl Servers for Held {
    fn servers(&self, subscription: &Subscription) -> Option<Vec<Imported>> {
        self.servers.get(&subscription.name).cloned()
    }

    fn groups(&self, subscription: &Subscription) -> Vec<ours_mod_subscriptions::Group> {
        self.groups
            .lock()
            .unwrap()
            .get(&subscription.name)
            .cloned()
            .unwrap_or_default()
    }

    fn report(&self, _: &Subscription, report: Report) {
        self.reports.lock().unwrap().push(report);
    }
}

/// A loaded configuration with what the subscriptions' module made of it.
struct Loaded {
    options: common::view::Options,
    warnings: Vec<String>,
    subscriptions: Vec<Subscription>,
    reports: Vec<Report>,
}

fn server(name: &str, json: &str) -> Imported {
    Imported {
        name: name.to_string(),
        outbound: ours_json::parse(json.as_bytes()).unwrap().value,
        detour: None,
    }
}

fn vless(name: &str, host: &str) -> Imported {
    server(
        name,
        &format!(
            r#"{{"vless":{{"server":"{host}:443","uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":{{"sni":"{host}"}}}}}}"#
        ),
    )
}

fn held(servers: Vec<(&str, Vec<Imported>)>) -> Arc<Held> {
    Arc::new(Held {
        servers: servers
            .into_iter()
            .map(|(name, servers)| (name.to_string(), servers))
            .collect(),
        groups: Mutex::default(),
        reports: Mutex::default(),
    })
}

fn try_load(source: &str, servers: &Arc<Held>) -> Result<Loaded, ours_native_config::Error> {
    servers.reports.lock().unwrap().clear();
    let reads: Arc<dyn Servers> = Arc::clone(servers) as Arc<dyn Servers>;
    let decoders = common::decoders().with_held("subscriptions", Arc::new(Reads(reads)));
    let loaded = ours_native_config::load_with(source, &decoders)?;
    let subscriptions = loaded
        .config
        .sections
        .get::<Subscriptions>("subscriptions")
        .map(|subscriptions| subscriptions.0.clone())
        .unwrap_or_default();
    let reports = servers.reports.lock().unwrap().clone();
    Ok(Loaded {
        options: common::view::sing_box(&loaded.config),
        warnings: loaded.warnings,
        subscriptions,
        reports,
    })
}

fn load(source: &str, servers: &Arc<Held>) -> Loaded {
    try_load(source, servers)
        .unwrap_or_else(|error| panic!("{}\n{source}", error.located(source.as_bytes())))
}

fn error(source: &str, servers: &Arc<Held>) -> String {
    match try_load(source, servers) {
        Ok(_) => panic!("loaded, expected an error:\n{source}"),
        Err(error) => error.located(source.as_bytes()),
    }
}

fn tags(loaded: &Loaded) -> Vec<String> {
    loaded
        .options
        .outbounds
        .iter()
        .map(|outbound| outbound.tag.clone())
        .collect()
}

fn members(loaded: &Loaded, group: &str) -> Vec<String> {
    loaded
        .options
        .group
        .iter()
        .find(|found| found.tag == group)
        .expect("group")
        .options
        .outbounds
        .clone()
}

fn json(loaded: &Loaded) -> String {
    ours_json::to_string_pretty(&loaded.options.encode())
        .split_whitespace()
        .collect()
}

const BASE: &str = "outbounds:
  direct:
    direct:
route:
  final:
    group: main
";

#[test]
fn servers_are_named_by_subscription_and_selected_by_pattern() {
    let source = format!(
        "{BASE}subscriptions:
  work:
    remote: https://panel.example/sub
    rename:
      - pattern: '^DE-(.*)$'
        to: 'Germany ${{1}}'
    exclude: '(?i)russia'
groups:
  main:
    members:
      - direct
      - match: \"work/*\"
    rank:
      manual:
        default: work/Germany 1
"
    );
    let servers = held(vec![(
        "work",
        vec![
            vless("DE-1", "de1.example"),
            vless("Russia", "ru.example"),
            vless("", "nl.example"),
            vless("DE-1", "de2.example"),
        ],
    )]);
    let loaded = load(&source, &servers);
    assert_eq!(
        members(&loaded, "main"),
        [
            "direct",
            "work/Germany 1",
            "work/nl.example:443",
            "work/Germany 1-1"
        ]
    );
    assert!(tags(&loaded).contains(&"work/Germany 1-1".to_string()));
    assert_eq!(loaded.reports[0].servers.len(), 3);
    assert_eq!(
        loaded.subscriptions[0].source,
        Source::Remote("https://panel.example/sub".to_string())
    );
    assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
    assert!(
        json(&loaded).contains("\"default\":\"work/Germany1\""),
        "{}",
        json(&loaded)
    );
}

/// Marks that reorder text are taken out of names, and a configuration written with them works on.
#[test]
fn a_server_loses_the_marks_in_its_name_and_not_its_references() {
    let source = format!(
        "{BASE}subscriptions:
  work:
    file: servers.txt
    include: \u{200e}
groups:
  main:
    members:
      - \"work/\u{202e}gro.live\"
      - match: \"*\u{200e}NL*\"
    rank:
      manual:
        default: \"work/\u{200e}NL 1\"
"
    );
    let servers = held(vec![(
        "work",
        vec![
            vless("\u{202e}gro.live\u{200e}", "a.example"),
            vless("\u{200e} NL 1", "b.example"),
            vless("NL 2", "c.example"),
        ],
    )]);
    let loaded = load(&source, &servers);
    assert_eq!(members(&loaded, "main"), ["work/gro.live", "work/NL 1"]);
    assert_eq!(loaded.reports[0].servers, ["work/gro.live", "work/NL 1"]);
    assert!(
        json(&loaded).contains("\"default\":\"work/NL1\""),
        "{}",
        json(&loaded)
    );
}

#[test]
fn a_subscription_without_servers_leaves_its_groups_empty() {
    let source = format!(
        "{BASE}subscriptions:
  home:
    file: /etc/servers.txt
groups:
  main:
    members:
      - match: \"home/*\"
      - home/gone
    rank:
      manual:
        default: home/gone
"
    );
    let loaded = load(&source, &held(vec![]));
    assert!(members(&loaded, "main").is_empty());
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("`main` is empty")),
        "{:?}",
        loaded.warnings
    );
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("default `home/gone`")),
        "{:?}",
        loaded.warnings
    );
}

#[test]
fn patterns_outside_subscriptions_must_still_match() {
    let source = format!("{BASE}groups:\n  main:\n    members:\n        - match: \"proxy-*\"\n");
    assert!(error(&source, &held(vec![])).contains("matches no outbound"));
}

#[test]
fn only_groups_reach_a_subscriptions_servers() {
    let subscription = "subscriptions:\n  work:\n    file: servers.txt\n";
    let servers = held(vec![("work", vec![vless("a", "a.example")])]);
    let group = "groups:\n  main:\n    members:\n        match: \"work/*\"\n";
    let detour = format!(
        "outbounds:\n  direct:\n    direct:\n    dial:\n      detour: work/a\n{subscription}{group}route:\n  final:\n    group: main\n"
    );
    assert!(
        error(&detour, &servers).contains("`work/a` is a server of a subscription"),
        "{}",
        error(&detour, &servers)
    );
    let to = format!(
        "outbounds:\n  direct:\n    direct:\n{subscription}{group}route:\n  final:\n    outbound: work/a\n"
    );
    assert!(error(&to, &servers).contains("reach it through a group"));
    let via = format!(
        "{BASE}{group}subscriptions:\n  work:\n    remote:\n      url: https://a.example/\n      via: work/a\n"
    );
    assert!(error(&via, &servers).contains("reach it through a group"));
}

#[test]
fn names_with_a_slash_are_reserved() {
    let source = "outbounds:\n  a/b:\n    direct:\nroute:\n  final:\n    outbound: a/b\n";
    assert!(error(source, &held(vec![])).contains("`/` is reserved"));
    let source = "inbounds:\n  in/1:\n    mixed:\n      listen: 127.0.0.1:1080\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n";
    assert!(error(source, &held(vec![])).contains("`/` is reserved"));
    let source = format!("{BASE}subscriptions:\n  a/b:\n    file: x\n");
    assert!(error(&source, &held(vec![])).contains("`/` is reserved"));
}

#[test]
fn patch_and_defaults_layer_under_and_over_the_server() {
    let source = "outbounds:
  defaults:
    dial:
      connect_timeout: 3s
      tcp:
        fast_open: true
  direct:
    direct:
subscriptions:
  work:
    file: servers.txt
    protocols: [vless]
    patch:
      tls:
        utls:
          fingerprint: firefox
      dial:
        connect_timeout: 1s
groups:
  main:
    members:
      match: \"work/*\"
route:
  final:
    group: main
";
    let ss = server(
        "ss",
        r#"{"shadowsocks":{"server":"s.example:8388","method":"2022-blake3-aes-128-gcm","password":"AAAAAAAAAAAAAAAAAAAAAA=="}}"#,
    );
    let loaded = load(
        source,
        &held(vec![("work", vec![vless("a", "a.example"), ss])]),
    );
    assert_eq!(members(&loaded, "main"), ["work/a"]);
    let json = json(&loaded);
    assert!(json.contains("\"fingerprint\":\"firefox\""), "{json}");
    assert!(
        json.contains("\"connect_timeout\":\"1s\"")
            && json.contains("\"tcp\":{\"fast_open\":true}"),
        "{json}"
    );
}

#[test]
fn a_server_that_does_not_load_is_left_out_with_what_dials_through_it() {
    let source = format!(
        "{BASE}subscriptions:\n  work:\n    file: servers.txt\ngroups:\n  main:\n    members:\n        match: \"work/*\"\n"
    );
    let broken = server(
        "broken",
        r#"{"vless":{"server":"b.example:443","uuid":"x","no_such_field":1}}"#,
    );
    let mut chained = vless("chained", "c.example");
    chained.detour = Some(0);
    let loaded = load(
        &source,
        &held(vec![(
            "work",
            vec![broken, chained, vless("fine", "f.example")],
        )]),
    );
    assert_eq!(members(&loaded, "main"), ["work/fine"]);
    let dropped: Vec<&str> = loaded.reports[0]
        .dropped
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(dropped, ["work/broken", "work/chained"]);
}

#[test]
fn chains_inside_a_subscription_name_the_server_in_full() {
    let source = format!(
        "{BASE}subscriptions:\n  work:\n    file: servers.txt\ngroups:\n  main:\n    members:\n        match: \"work/*\"\n"
    );
    let mut chained = vless("exit", "e.example");
    chained.detour = Some(0);
    let loaded = load(
        &source,
        &held(vec![("work", vec![vless("entry", "a.example"), chained])]),
    );
    assert!(
        json(&loaded).contains("\"detour\":\"work/entry\""),
        "{}",
        json(&loaded)
    );
}

#[test]
fn dns_rules_see_the_servers_of_subscriptions() {
    let source = format!(
        "{BASE}subscriptions:
  work:
    file: servers.txt
groups:
  main:
    members:
      match: \"work/*\"
dns:
  upstreams:
    local:
      local:
  final:
    upstream: local
  rules:
    - match:
        outbound: \"work/*\"
      to:
        upstream: local
    - match:
        outbound: \"other/*\"
      to:
        upstream: local
"
    );
    let loaded = load(
        &source.replace("other/*", "work/zz*"),
        &held(vec![("work", vec![vless("a", "a.example")])]),
    );
    assert!(
        json(&loaded).contains("\"outbound\":\"work/a\""),
        "{}",
        json(&loaded)
    );
    assert!(
        json(&loaded).contains("\"invert\":true"),
        "{}",
        json(&loaded)
    );
}

#[test]
fn settings_are_checked() {
    let bad = |subscription: &str| {
        error(
            &format!(
                "{BASE}groups:\n  main:\n    members: [direct]\nsubscriptions:\n  work:\n{subscription}"
            ),
            &held(vec![]),
        )
    };
    assert!(bad("    file: a\n    remote: https://a/\n").contains("one source"));
    assert!(bad("    remote: ftp://a/\n").contains("http:// or https://"));
    assert!(bad("    remote:\n      update: 1h\n").contains("remote: expected `url`"));
    assert!(
        bad("    remote:\n      url: https://a/\n      update: 1ns\n")
            .contains("update: at least 1m")
    );
    assert!(
        bad("    remote: https://a/\n    via: direct\n")
            .contains("`via` belongs inside the `remote` block")
    );
    assert!(bad("    remote: https://a/\n    include: '(['\n").contains("include:"));
    assert!(
        bad("    file: a\n    update: 1h\n").contains("`update` belongs inside the `remote` block")
    );
    assert!(
        bad("    remote:\n      url: https://a/\n      via: nowhere\n")
            .contains("no outbound or group `nowhere`")
    );
    let subscriptions = load(&format!("{BASE}groups:\n  main:\n    members: [direct]\nsubscriptions:\n  w:\n    remote:\n      url: https://a/\n      update: 30m\n      headers:\n        User-Agent: Happ\n"), &held(vec![])).subscriptions;
    assert_eq!(
        subscriptions[0].update,
        std::time::Duration::from_secs(1800)
    );
    assert_eq!(
        subscriptions[0].headers,
        [("User-Agent".to_string(), "Happ".to_string())]
    );
    assert_eq!(
        subscriptions[0].hwid,
        ours_mod_subscriptions::config::Hwid::Auto
    );
    let hwid = |members: &str| {
        load(&format!("{BASE}groups:\n  main:\n    members: [direct]\nsubscriptions:\n  w:\n    remote:\n      url: https://a/\n{members}"), &held(vec![])).subscriptions[0].hwid.clone()
    };
    assert_eq!(
        hwid("      hwid: random\n"),
        ours_mod_subscriptions::config::Hwid::Random
    );
    assert_eq!(
        hwid("      hwid: none\n"),
        ours_mod_subscriptions::config::Hwid::None
    );
    assert_eq!(
        hwid("      hwid: 1a2b-3c4d\n"),
        ours_mod_subscriptions::config::Hwid::Fixed("1a2b-3c4d".to_string())
    );
    assert_eq!(
        hwid("      headers:\n        X-HWID: 1a2b\n"),
        ours_mod_subscriptions::config::Hwid::None
    );
    assert!(bad("    remote:\n      url: https://a/\n      headers:\n        x-hwid: 1a2b\n      hwid: auto\n").contains("among the headers"));
    assert!(
        bad("    file: a\n    hwid: auto\n").contains("`hwid` belongs inside the `remote` block")
    );
}

/// The groups of the loaded configuration: the name, the members and how one is chosen.
fn groups(loaded: &Loaded) -> Vec<(String, Vec<String>, String)> {
    loaded
        .options
        .group
        .iter()
        .map(|group| {
            (
                group.tag.clone(),
                group.options.outbounds.clone(),
                group.options.rank.name().to_string(),
            )
        })
        .collect()
}

fn described(
    name: &str,
    servers: &[usize],
    groups: &[usize],
    rank: &str,
) -> ours_mod_subscriptions::Group {
    use ours_mod_subscriptions::Grouped;
    let members = servers
        .iter()
        .map(|index| Grouped::Server(*index))
        .chain(groups.iter().map(|index| Grouped::Group(*index)))
        .collect();
    ours_mod_subscriptions::Group {
        name: name.to_string(),
        members,
        rank: ours_json::parse(rank.as_bytes()).unwrap().value,
    }
}

const ALONE: &str = "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    group: work\n";

#[test]
fn the_servers_of_a_subscription_are_gathered_in_its_group() {
    let servers = held(vec![(
        "work",
        vec![vless("a", "a.example"), vless("b", "b.example")],
    )]);
    let loaded = load(
        &format!("{ALONE}subscriptions:\n  work:\n    file: servers.txt\n"),
        &servers,
    );
    assert_eq!(
        groups(&loaded),
        [(
            "work".to_string(),
            vec!["work/a".to_string(), "work/b".to_string()],
            "manual".to_string()
        )]
    );

    let loaded = load(
        &format!(
            "{ALONE}subscriptions:\n  work:\n    file: servers.txt\n    group:\n      rank:\n        delay:\n          pick: 2\n"
        ),
        &servers,
    );
    assert_eq!(groups(&loaded)[0].2, "delay");

    let without = "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\nsubscriptions:\n  work:\n    file: servers.txt\n    group: false\n";
    assert!(groups(&load(without, &servers)).is_empty());
    assert!(error(&format!("{ALONE}subscriptions:\n  work:\n    file: servers.txt\n    group:\n      members: [direct]\n"), &servers).contains("the members are the subscription's"));
    assert!(error(&format!("{ALONE}groups:\n  work:\n    members: [direct]\nsubscriptions:\n  work:\n    file: servers.txt\n"), &servers).contains("already the name"));

    // No server now: the group is there and refuses connections until there is one.
    let loaded = load(
        &format!("{ALONE}subscriptions:\n  work:\n    file: servers.txt\n"),
        &held(vec![]),
    );
    assert_eq!(
        groups(&loaded),
        [("work".to_string(), Vec::new(), "manual".to_string())]
    );
}

#[test]
fn the_groups_a_subscription_describes_are_taken_with_the_members_that_are_here() {
    let servers = held(vec![(
        "work",
        vec![
            vless("a", "a.example"),
            vless("b", "b.example"),
            vless("c", "c.example"),
        ],
    )]);
    servers.groups.lock().unwrap().insert(
        "work".to_string(),
        vec![
            described("Everything", &[0, 1, 2], &[], "null"),
            described(
                "Fast",
                &[0, 1],
                &[],
                r#"{"delay": {"probe": {"interval": "1m"}}}"#,
            ),
            described("Any", &[2], &[1], "null"),
            described("Gone", &[1], &[], "null"),
        ],
    );
    let source = |settings: &str| {
        format!(
            "{ALONE}subscriptions:\n  work:\n    file: servers.txt\n    group: false\n{settings}"
        )
    };
    let names = |loaded: &Loaded| {
        groups(loaded)
            .into_iter()
            .map(|(name, members, rank)| format!("{name}={}:{rank}", members.join(",")))
            .collect::<Vec<_>>()
    };
    let route = |source: String| source.replace("group: work\n", "group: work/Fast\n");

    // A group of every server is the subscription's own, so it is left to that one.
    assert_eq!(
        names(&load(&route(source("")), &servers)),
        [
            "work/Fast=work/a,work/b:delay",
            "work/Any=work/c,work/Fast:manual",
            "work/Gone=work/b:manual"
        ]
    );
    assert_eq!(
        names(&load(&route(source("    import_groups: all\n")), &servers)).len(),
        4
    );
    let none = source("    import_groups: none\n").replace("group: work\n", "outbound: direct\n");
    assert!(names(&load(&none, &servers)).is_empty());

    // What the provider said of the choice gives way to what is written here.
    let replaced = load(
        &route(source(
            "    import_groups:\n      as:\n        rank: order\n",
        )),
        &servers,
    );
    assert_eq!(
        names(&replaced),
        [
            "work/Fast=work/a,work/b:order",
            "work/Any=work/c,work/Fast:order",
            "work/Gone=work/b:order"
        ]
    );

    // A member the filters left out is no member, and a group with none left is no group.
    let filtered = load(&route(source("    exclude: '^b$'\n")), &servers);
    assert_eq!(
        names(&filtered),
        ["work/Fast=work/a:delay", "work/Any=work/c,work/Fast:manual"]
    );

    // With its own group, the subscription gathers the servers and the groups alike.
    let gathered = load(
        &format!("{ALONE}subscriptions:\n  work:\n    file: servers.txt\n"),
        &servers,
    );
    assert!(
        names(&gathered)
            .contains(&"work=work/a,work/b,work/c,work/Fast,work/Any,work/Gone:manual".to_string()),
        "{:?}",
        names(&gathered)
    );
    assert!(
        error(&source("    import_groups: some\n"), &servers).contains("`auto`, `all` or `none`")
    );

    // A group the provider dropped is named still: what went to it goes where `final` says.
    let rule = "outbounds:\n  direct:\n    direct:\nroute:\n  rules:\n    - match:\n        port: 80\n      to:\n        group: work/Old\n  final:\n    outbound: direct\nsubscriptions:\n  work:\n    file: servers.txt\n    group: false\n";
    let stood_in = load(rule, &servers);
    assert!(
        names(&stood_in).contains(&"work/Old=direct:manual".to_string()),
        "{:?}",
        names(&stood_in)
    );
    assert!(
        stood_in.warnings.iter().any(
            |warning| warning.contains("`work/Old` is not among those of its subscription now")
        ),
        "{:?}",
        stood_in.warnings
    );
    assert!(
        error(&rule.replace("group: work/Old", "group: work/a"), &servers)
            .contains("is an outbound")
            || error(&rule.replace("group: work/Old", "group: work/a"), &servers)
                .contains("server of a subscription")
    );
}

#[test]
fn groups_a_subscription_describes_in_a_loop_lose_one_member() {
    let servers = held(vec![(
        "work",
        vec![vless("a", "a.example"), vless("b", "b.example")],
    )]);
    servers.groups.lock().unwrap().insert(
        "work".to_string(),
        vec![
            described("One", &[0], &[1], "null"),
            described("Two", &[1], &[0], "null"),
        ],
    );
    let source = format!(
        "{ALONE}subscriptions:\n  work:\n    file: servers.txt\n    group: false\n    import_groups: all\n"
    )
    .replace("group: work\n", "group: work/One\n");
    let loaded = load(&source, &servers);
    let names: Vec<String> = groups(&loaded)
        .into_iter()
        .map(|(name, members, _)| format!("{name}={}", members.join(",")))
        .collect();
    assert_eq!(names, ["work/One=work/a,work/Two", "work/Two=work/b"]);
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("they contain each other")),
        "{:?}",
        loaded.warnings
    );
}
