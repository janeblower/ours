//! The process conditions in route rules, DNS rules and rule-sets, through the router that
//! takes them from this module.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use ours_api::route::Rules;
use ours_api::{
    BoxFuture, Destination, Metadata, Network, Outbound, Outbounds, PacketConn, Stream,
};
use ours_route_api::rules::Detached;
use ours_route_api::walk::{Decision, walk};

const SCOPE: Detached = Detached(&[&ours_mod_rule_process::MODULE]);

/// Route rules as sing-box writes them, with this module's conditions under `extensions`.
fn compile(json: &str) -> Result<Arc<dyn Rules>, String> {
    let text = format!(r#"{{"route": {{"rules": {json}}}}}"#);
    let mut written: ours_mod_router::options::RouteRules =
        ours_codec::section(text.as_bytes(), "route").unwrap();
    for rule in &mut written.rules {
        rule.resolve(&SCOPE).map_err(|error| error.message)?;
    }
    ours_mod_router::compile_with(&written.rules, &Default::default(), None)
}

fn rules(json: &str) -> Arc<dyn Rules> {
    compile(json).unwrap()
}

fn connection() -> Metadata {
    Metadata::new(
        "in".into(),
        "tproxy",
        Network::Tcp,
        "192.168.1.10:50000".parse().unwrap(),
        Destination::Socket("192.0.2.1:80".parse().unwrap()),
    )
}

fn of_curl() -> Metadata {
    let mut metadata = connection();
    metadata.learn().process = Some(Arc::new(ours_api::Process {
        uid: 1000,
        user: Some("alice".into()),
        paths: vec!["/usr/bin/curl".into(), "/usr/bin/wget".into()],
    }));
    metadata
}

fn route(rules: &Arc<dyn Rules>, metadata: &Metadata) -> Decision {
    walk(rules.as_ref(), metadata, None).0
}

#[test]
fn process_conditions_match_the_executables_and_the_user() {
    for (condition, matched) in [
        (r#""process_name": "curl""#, true),
        (r#""process_name": "wget""#, true),
        (r#""process_name": "ssh""#, false),
        (r#""process_path": "/usr/bin/curl""#, true),
        (r#""process_path": "curl""#, false),
        (r#""process_path_regex": "^/usr/bin/(curl|wget)$""#, true),
        (r#""process_path_regex": "^/opt/""#, false),
        (r#""user": "alice""#, true),
        (r#""user": "bob""#, false),
        (r#""user_id": 1000"#, true),
        (r#""user_id": 0"#, false),
    ] {
        let compiled = rules(&format!(
            r#"[{{"extensions": {{{condition}}}, "outbound": "a"}}]"#
        ));
        assert_eq!(
            route(&compiled, &of_curl()) == Decision::Outbound("a".into()),
            matched,
            "{condition}"
        );
    }
}

#[test]
fn a_connection_without_a_process_matches_no_process_condition() {
    for condition in [r#""process_name": "curl""#, r#""user_id": 1000"#] {
        let compiled = rules(&format!(
            r#"[{{"extensions": {{{condition}}}, "outbound": "a"}}]"#
        ));
        assert_eq!(
            route(&compiled, &connection()),
            Decision::Default,
            "{condition}"
        );
    }
}

#[test]
fn a_process_condition_is_one_more_condition_of_the_rule() {
    let compiled = rules(
        r#"[{"port": 80, "extensions": {"process_name": ["curl", "ssh"], "user": "alice"}, "outbound": "a"}]"#,
    );
    assert_eq!(
        compiled.describe(0),
        "port=80 process_name=[curl ssh] user=alice"
    );
    assert_eq!(route(&compiled, &of_curl()), Decision::Outbound("a".into()));
    let mut why = String::new();
    assert!(compiled.matches(0, &of_curl(), Some(&mut why)));
    assert_eq!(why, "port=80 ✓, process_name=[curl ssh] ✓, user=alice ✓");
    let compiled =
        rules(r#"[{"port": 443, "extensions": {"process_name": "curl"}, "outbound": "a"}]"#);
    assert_eq!(
        route(&compiled, &of_curl()),
        Decision::Default,
        "the port fails"
    );
}

#[test]
fn a_rule_with_a_process_condition_has_the_process_looked_up() {
    let compiled = rules(
        r#"[{"domain_suffix": "example.com", "extensions": {"process_name": "curl"}, "outbound": "a"}]"#,
    );
    assert!(compiled.needs(&connection()).process);
    assert!(compiled.dependencies().process);
    assert!(
        !compiled.needs(&of_curl()).process,
        "a learned process is not looked up again"
    );
}

#[test]
fn what_cannot_be_read_is_named() {
    for (condition, error) in [
        (
            r#""package_name": "com.example""#,
            "package_name: only supported on Android",
        ),
        (
            r#""package_name_regex": "^com\\.""#,
            "package_name_regex: only supported on Android",
        ),
        (
            r#""process_path_regex": "(""#,
            "process_path_regex: parse expression 0: ",
        ),
        (
            r#""process_title": "x""#,
            "unknown condition `process_title`",
        ),
    ] {
        let found = compile(&format!(
            r#"[{{"extensions": {{{condition}}}, "outbound": "a"}}]"#
        ))
        .err()
        .unwrap();
        assert!(found.starts_with(error), "{condition}: {found}");
    }
}

#[test]
fn a_rule_not_read_by_the_module_does_not_compile() {
    let written: ours_mod_router::options::RouteRules = ours_codec::section(
        br#"{"route": {"rules": [{"extensions": {"process_name": "curl"}, "outbound": "a"}]}}"#,
        "route",
    )
    .unwrap();
    let error = ours_mod_router::compile_with(&written.rules, &Default::default(), None)
        .err()
        .unwrap();
    assert_eq!(
        error,
        "parse rule[0]: process_name: the condition was not read by its module"
    );
}

#[test]
fn a_dns_rule_takes_the_conditions_too() {
    let text = br#"{"dns": {"servers": [{"type": "local", "tag": "s"}], "rules": [{"extensions": {"process_name": "curl"}, "server": "s"}]}}"#;
    let mut options: ours_dns_types::options::DNSOptions =
        ours_codec::section(text, "dns").unwrap();
    for rule in &mut options.raw.rules {
        rule.resolve(&SCOPE).unwrap();
    }
    let compiled = ours_mod_router::compile_dns(&options.raw.rules, &Default::default()).unwrap();
    let (with, without) = (of_curl(), connection());
    let query = |metadata| ours_dns_types::rules::Query {
        metadata: Some(metadata),
        domain: "example.com".into(),
        ..Default::default()
    };
    let mut why = String::new();
    assert!(compiled.matches(0, &query(&with), Default::default(), Some(&mut why)));
    assert_eq!(why, "process_name=curl ✓");
    assert!(!compiled.matches(0, &query(&without), Default::default(), None));
}

struct Unused;

impl Outbound for Unused {
    fn kind(&self) -> &'static str {
        "unused"
    }

    fn tag(&self) -> &str {
        "unused"
    }

    fn connect_stream<'a>(&'a self, _metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
}

/// A rule matching the inline rule-set of `headless`, built with or without this module.
fn through_rule_set(headless: &str, with_module: bool) -> Result<Arc<dyn Rules>, String> {
    let text = format!(
        r#"{{"route": {{"rule_set": [{{"tag": "set", "rules": [{headless}]}}], "rules": [{{"rule_set": "set", "outbound": "a"}}]}}}}"#
    );
    let written: ours_mod_router::options::RouteRules =
        ours_codec::section(text.as_bytes(), "route").unwrap();
    let dns = ours_api::DnsCell::new();
    let modules: &[&'static ours_api::Module] = if with_module {
        &[&ours_mod_rule_process::MODULE]
    } else {
        &[]
    };
    let services = ours_api::Services::of(Arc::new(ours_api::Extensions::new(modules)));
    let cx = ours_api::Context {
        default_mark: 0,
        dns: &dns,
        services: &services,
        host: None,
    };
    let default: Arc<dyn Outbound> = Arc::new(Unused);
    let outbounds = Outbounds {
        tagged: &HashMap::new(),
        default: &default,
    };
    let mut built = HashMap::new();
    built.insert(
        "set".to_string(),
        ours_mod_router::build_from_options("set", &written.rule_set[0], &outbounds, &cx)?,
    );
    ours_mod_router::compile(&written.rules, &built)
}

#[test]
fn a_rule_set_names_the_conditions_by_the_keys_of_its_format() {
    let compiled = through_rule_set(
        r#"{"process_name": "curl"}, {"process_path_regex": "^/opt/"}"#,
        true,
    )
    .unwrap();
    assert_eq!(route(&compiled, &of_curl()), Decision::Outbound("a".into()));
    assert_eq!(route(&compiled, &connection()), Decision::Default);
    assert!(
        compiled.needs(&connection()).process,
        "a rule-set's condition has the process looked up"
    );
    let error = through_rule_set(r#"{"process_name": "curl"}"#, false)
        .err()
        .unwrap();
    assert_eq!(
        error,
        "parse rule_set.rules.[0]: process_name: no module of this build reads the condition"
    );
}
