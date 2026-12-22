//! What the native schema has beyond the converter's output: shared defaults, patterns, the
//! kind of a reference, logic, and errors that point into the file.

use crate::common;

use ours_codec::Encode;

/// The loaded options as sing-box JSON with whitespace removed, for substring checks.
fn loaded(source: &str) -> String {
    let options = ours_native_config::load(source, &common::decoders())
        .unwrap_or_else(|error| panic!("{}\n{source}", error.located(source.as_bytes())));
    ours_json::to_string_pretty(&common::view::sing_box(&options).encode())
        .split_whitespace()
        .collect()
}

fn error(source: &str) -> String {
    match ours_native_config::load(source, &common::decoders()) {
        Ok(_) => panic!("loaded, expected an error:\n{source}"),
        Err(error) => error.located(source.as_bytes()),
    }
}

fn outbound(json: &str, tag: &str) -> String {
    let start = json
        .find(&format!("\"tag\":\"{tag}\""))
        .unwrap_or_else(|| panic!("no outbound {tag} in {json}"));
    let open = json[..start].rfind('{').unwrap();
    let close = start + json[start..].find('}').unwrap();
    json[open..=close].to_string()
}

const ROUTE: &str = "route:\n  final:\n    outbound: direct\n";

#[test]
fn defaults_reach_outbounds_field_by_field() {
    let json = loaded(&format!(
        "outbounds:
  defaults:
    dial:
      interface: eth0
      connect_timeout: 3s
    tls:
      sni: default.example
  direct:
    direct:
  proxy:
    trojan:
      server: a.example:443
      password: x
      tls:
        alpn: [h2]
    dial:
      connect_timeout: 1s
{ROUTE}"
    ));
    let direct = outbound(&json, "direct");
    assert!(
        direct.contains("\"interface\":\"eth0\"") && !direct.contains("\"sni\""),
        "{direct}"
    );
    assert!(
        json.contains("\"connect_timeout\":\"1s\""),
        "own value wins: {json}"
    );
    assert!(json.contains("\"sni\":\"default.example\""), "{json}");
}

#[test]
fn groups_take_members_by_pattern() {
    let json = loaded(&format!(
        "outbounds:
  direct:
    direct:
  proxy-de-1:
    direct:
  proxy-de-2:
    direct:
  proxy-nl-1:
    direct:
groups:
  de:
    members:
      match: \"proxy-{{de,xx}}-*\"
    rank: delay
{ROUTE}"
    ));
    assert!(
        json.contains("\"members\":[\"proxy-de-1\",\"proxy-de-2\"]"),
        "{json}"
    );
}

#[test]
fn a_group_cannot_contain_itself() {
    let message = error(&format!(
        "outbounds:
  direct:
    direct:
groups:
  a:
    members: [b]
  b:
    members: [a, direct]
{ROUTE}"
    ));
    assert_eq!(message, "5:3: group `a` contains itself: a -> b -> a");
}

#[test]
fn a_reference_names_its_kind() {
    let base = "outbounds:\n  direct:\n    direct:\ngroups:\n  main:\n    members: [direct]\n";
    assert_eq!(
        error(&format!("{base}route:\n  final:\n    outbound: main\n")),
        "9:15: `main` is a group: use `group: main`"
    );
    assert_eq!(
        error(&format!("{base}route:\n  final: main\n")),
        "8:10: to: expected `block`, `hijack-dns`, `bypass`, `outbound: <name>`, `group: <name>` or `block: <method>`: `main` is a group, use `group: main`"
    );
    assert_eq!(
        error(
            "outbounds:\n  direct:\n    direct:\ngroups:\n  direct:\n    members: [direct]\nroute:\n  final: block\n"
        ),
        "5:3: `direct` is already the name of an outbound (first at 2:3)"
    );
}

#[test]
fn logic_and_shorthands() {
    let json = loaded(
        "outbounds:
  direct:
    direct:
rule_sets:
  geoip-ru:
    file: /etc/ru.srs
route:
  rules:
    - match:
        not:
          any:
            - port: 853
            - geoip: ru
      to: block
  final:
    outbound: direct
",
    );
    assert!(
        json.contains("\"type\":\"logical\",\"mode\":\"or\""),
        "{json}"
    );
    assert!(
        json.contains("\"rule_set\":\"geoip-ru\"") || json.contains("\"rule_set\":[\"geoip-ru\"]"),
        "{json}"
    );
    assert!(json.contains("\"invert\":true"), "{json}");
    assert_eq!(
        error(
            "outbounds:\n  direct:\n    direct:\nroute:\n  rules:\n    - match:\n        geosite: cn\n      to: block\n  final:\n    outbound: direct\n"
        ),
        "7:18: no rule-set `geosite-cn`"
    );
}

#[test]
fn dns_rules_on_outbounds() {
    let source = "outbounds:
  direct:
    direct:
  wg-home:
    direct:
  wg-work:
    direct:
dns:
  upstreams:
    local:
      local:
    wg-dns:
      udp: 10.8.0.1
      via: wg-home
  rules:
    - match:
        outbound: direct
      to:
        upstream: local
    - match:
        outbound: \"wg-*\"
      to:
        upstream: wg-dns
  final:
    upstream: local
route:
  final:
    outbound: direct
";
    let json = loaded(source);
    assert!(
        outbound(&json, "direct").contains("\"domain_resolver\":\"local\""),
        "a leading rule is the resolver: {json}"
    );
    assert!(
        json.contains("\"outbound\":[\"wg-home\",\"wg-work\"]"),
        "a pattern stays a rule: {json}"
    );
    let missing = source.replace("\"wg-*\"", "\"vpn-*\"");
    assert_eq!(
        error(&missing),
        "21:19: `vpn-*` matches no outbound or group"
    );
}

#[test]
fn upstreams_given_by_name_need_a_bootstrap() {
    let source = "outbounds:\n  direct:\n    direct:\ndns:\n  upstreams:\n    google:\n      https: dns.google\n  final:\n    upstream: google\n";
    assert_eq!(
        error(&format!("{source}{ROUTE}")),
        "6:5: upstream `google` is given by name, but no `bootstrap` resolves it"
    );
    let with = source.replace(
        "  upstreams:\n",
        "  bootstrap: plain\n  upstreams:\n    plain:\n      udp: 8.8.8.8\n",
    );
    assert!(loaded(&format!("{with}{ROUTE}")).contains("\"domain_resolver\":\"plain\""));
    let chained = with.replace("udp: 8.8.8.8", "dot: dns.quad9.net");
    assert_eq!(
        error(&format!("{chained}{ROUTE}")),
        "5:14: bootstrap `plain` must be given by IP address or be `local`"
    );
}

#[test]
fn leaf_blocks_take_exact_names_and_report_positions() {
    let outbound = |block: &str| {
        format!("outbounds:\n  direct:\n    direct:\n  proxy:\n    vless:\n{block}{ROUTE}")
    };
    assert_eq!(
        error(&outbound("      Server: a.example:443\n")),
        "6:7: unknown field `Server`, did you mean `server`? expected one of: server, uuid, flow, network, packet_encoding, encryption, tls, transport, mux"
    );
    assert_eq!(
        error(&outbound("      server: a.example:443\n      uuid: 123\n")),
        "7:13: expected a string, found a number (quote it to keep it text: \"…\")"
    );
    assert_eq!(
        error(&outbound("      server: a.example:99999\n")),
        "6:15: server: `a.example:99999` is not `host:port`"
    );
}

#[test]
fn removed_and_misplaced() {
    let dns = "outbounds:\n  direct:\n    direct:\ndns:\n  upstreams:\n    local:\n      local:\n  fakeip:\n    inet4: 198.18.0.0/15\n  rules:\n    - do: route\n  final:\n    upstream: local\n";
    assert_eq!(
        error(&format!("{dns}{ROUTE}")),
        "11:11: do: there is no `route` label: see `auto_nft.fakeip_for_direct`"
    );
    assert_eq!(
        error("outbounds:\n  direct:\n    direct:\n"),
        "1:1: route: `final` is required"
    );
    assert_eq!(
        error(&format!("outbounds:\n  block:\n    block:\n{ROUTE}")),
        "3:5: there is no `block` outbound: refuse with the route action `to: block`"
    );
}

#[test]
fn dns_listens_through_a_direct_inbound() {
    let json = loaded(
        "inbounds:
  dns:
    mixed:
      listen: 127.0.0.1:1080
outbounds:
  direct:
    direct:
dns:
  listen: [\"127.0.0.42:53\", \":5353\"]
  upstreams:
    local:
      local:
  final:
    upstream: local
route:
  rules:
    - match:
        port: 853
      to: block
  final:
    outbound: direct
",
    );
    assert!(
        json.contains(
            "{\"type\":\"direct\",\"tag\":\"dns-1\",\"listen\":\"127.0.0.42\",\"listen_port\":53}"
        ),
        "{json}"
    );
    assert!(
        json.contains("{\"type\":\"direct\",\"tag\":\"dns-2\",\"listen_port\":5353}"),
        "{json}"
    );
    assert!(
        json.contains(concat!(
            "\"rules\":[{\"inbound\":[\"dns-1\",\"dns-2\"],\"action\":\"sniff\",\"sniffer\":\"dns\"},",
            "{\"inbound\":[\"dns-1\",\"dns-2\"],\"protocol\":\"dns\",\"action\":\"hijack-dns\"},",
            "{\"inbound\":[\"dns-1\",\"dns-2\"],\"action\":\"reject\"}"
        )),
        "the listeners' rules come first, sniffed before hijacked: {json}"
    );
}

/// What reaches the process past `final: bypass` goes out directly, not through the first outbound
/// written, which may well be a proxy.
#[test]
fn final_bypass_goes_direct() {
    let json = loaded(
        "outbounds:\n  proxy:\n    socks:\n      server: 192.0.2.1:1080\nroute:\n  final: bypass\n",
    );
    assert_eq!(
        outbound(&json, "bypass"),
        "{\"type\":\"direct\",\"tag\":\"bypass\"}",
        "{json}"
    );
    assert!(json.contains("\"final\":\"bypass\""), "{json}");
}

/// Inbound fields of sing-box that rule actions replaced are refused with what to write instead,
/// not taken and ignored.
#[test]
fn removed_inbound_fields_say_what_replaced_them() {
    let inbound = |field: &str| {
        format!(
            "inbounds:\n  in:\n    socks:\n      listen: 127.0.0.1:1080\n      {field}\n{ROUTE}outbounds:\n  direct:\n    direct:\n"
        )
    };
    assert_eq!(
        error(&inbound("sniff: true")),
        "5:7: `sniff` is not an inbound field: sniffing is the `sniff` rule action"
    );
    assert_eq!(
        error(&inbound("domain_strategy: ipv4_only")),
        "5:7: `domain_strategy` is not an inbound field: resolving is the `resolve` rule action"
    );
    assert_eq!(
        error(&inbound("proxy_protocol: true")),
        "5:7: `proxy_protocol` is not an inbound field: the PROXY protocol is not supported"
    );
}

/// A misspelled top-level key is what the error names, even when a section before it fails too.
#[test]
fn an_unknown_top_level_key_is_named_first() {
    let error = error(
        "outbounds:\n  direct:\n    direct:\n      bogus: 1\nroutes:\n  final:\n    outbound: direct\n",
    );
    assert!(
        error.starts_with("5:1: configuration: unknown field `routes`"),
        "{error}"
    );
}

/// A misspelt field is named at its key, with the closest of the names its block allows in the
/// configuration's own spelling, and so is a misspelt name of an outbound.
#[test]
fn a_misspelt_name_is_told_with_the_closest() {
    let proxy = |block: &str| {
        format!(
            "outbounds:\n  direct:\n    direct:\n  proxy:\n    vless:\n      server: a.example:443\n      uuid: 0b2e3f60-4b4f-4d5e-9c1a-2f3e4d5c6b7a\n{block}{ROUTE}"
        )
    };
    let error = error(&proxy(
        "      tls:\n        sni: a.example\n        insecur: true\n",
    ));
    assert!(
        error.starts_with(
            "10:9: unknown field `insecur`, did you mean `insecure`? expected one of: "
        ) && error.contains(" sni,")
            && !error.contains("server_name"),
        "{error}"
    );
    let error = self::error(&proxy("    dial:\n      conect_timeout: 5s\n"));
    assert!(
        error.starts_with("9:7: unknown field `conect_timeout`, did you mean `connect_timeout`?")
            && error.contains(" fwmark,")
            && !error.contains("routing_mark"),
        "{error}"
    );
    let rule = "outbounds:\n  direct:\n    direct:\nroute:\n  rules:\n    - match:\n        domain_sufix: example.org\n      to:\n        outbound: direct\n  final:\n    outbound: direct\n";
    assert!(
        self::error(rule)
            .starts_with("7:9: unknown field `domain_sufix`, did you mean `domain_suffix`?"),
        "{}",
        self::error(rule)
    );
    let error =
        self::error("outbounds:\n  proxy:\n    direct:\nroute:\n  final:\n    outbound: prxy\n");
    assert_eq!(error, "6:15: no outbound `prxy`, did you mean `proxy`?");
    let error = self::error("outbound:\n  direct:\n    direct:\n");
    assert!(error.starts_with("1:1: configuration: unknown field `outbound`, did you mean `outbounds`? expected one of: "), "{error}");
}

/// The DNS section has one spelling of its cache, and no conditions a rule could never meet.
#[test]
fn dns_refuses_what_it_writes_otherwise_or_never_matches() {
    let dns = |extra: &str| {
        format!(
            "dns:\n  upstreams:\n    up:\n      udp: 1.1.1.1\n{extra}  final:\n    upstream: up\n{ROUTE}outbounds:\n  direct:\n    direct:\n"
        )
    };
    assert_eq!(
        error(&dns("  cache_capacity: 10\n")),
        "5:3: dns: `cache_capacity` is `cache.capacity`"
    );
    assert!(error(&dns("  rules:\n    - match:\n        any:\n          - response_rcode: NXDOMAIN\n      to: block\n")).contains("`response_rcode` looks at an answer"));
    let race = |on: &str| {
        dns(&format!(
            "  rules:\n    - match: {{domain: a.example}}\n      do: {{options: {{cache: false, race: {on}}}}}\n"
        ))
    };
    assert_eq!(error(&race("true")), "7:36: `race` is not supported");
    loaded(&race("false"));
}
