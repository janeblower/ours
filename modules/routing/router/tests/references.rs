//! The tags each part of a configuration names other components by.

use ours_codec::{RefKind, Reference, References};

fn refs(value: &impl References) -> Vec<(RefKind, String)> {
    let mut out: Vec<Reference> = Vec::new();
    value.references(&mut out);
    let mut out: Vec<(RefKind, String)> = out
        .into_iter()
        .map(|reference| (reference.kind, reference.tag))
        .collect();
    out.sort();
    out
}

fn tags(items: &[(RefKind, &str)]) -> Vec<(RefKind, String)> {
    let mut out: Vec<(RefKind, String)> = items
        .iter()
        .map(|&(kind, tag)| (kind, tag.to_string()))
        .collect();
    out.sort();
    out
}

const CONFIG: &str = r#"{
  "http_clients": [{"tag": "hc", "detour": "proxy"}],
  "inbounds": [
    {"listener": {"netns": "ns1"}, "detour": "in2"},
    {"listen_port": 443}
  ],
  "outbounds": [
    {"domain_resolver": "dns-local"},
    {"detour": "direct", "netns": "ns1"}
  ],
  "route": {
    "final": "select",
    "rules": [
      {"inbound": ["in"], "rule_set": "geo", "outbound": "proxy"},
      {"type": "logical", "mode": "or", "rules": [{"inbound": "in2"}, {"rule_set": ["geo2"]}], "outbound": "direct"}
    ],
    "rule_set": [
      {"type": "remote", "tag": "geo", "url": "https://x.example/geo.srs", "http_client": "hc"},
      {"type": "remote", "tag": "geo2", "url": "https://x.example/geo2.srs", "http_client": {"detour": "direct"}}
    ],
    "default_domain_resolver": {"server": "dns-remote"}
  },
  "dns": {
    "servers": [
      {"type": "local", "tag": "dns-local"},
      {"type": "tls", "tag": "dns-remote", "server": "1.1.1.1", "dial": {"detour": "proxy"}}
    ],
    "rules": [{"rule_set": "geo", "action": "route", "server": "dns-local"}],
    "final": "dns-remote"
  }
}"#;

#[test]
fn every_kind_of_reference_is_collected() {
    use RefKind::*;
    #[derive(ours_codec::Options, Default)]
    struct Sections {
        http_clients: Vec<ours_http_config::HTTPClient>,
        inbounds: Vec<ours_config::options::DirectInboundOptions>,
        outbounds: Vec<ours_config::options::DirectOutboundOptions>,
        route: Option<ours_mod_router::options::RouteRules>,
        dns: Option<ours_dns_types::options::DNSOptions>,
    }
    let options: Sections = ours_codec::decode_new(
        &ours_json::parse(CONFIG.as_bytes()).unwrap(),
        &mut ours_codec::Cx::new(),
    )
    .unwrap();
    assert_eq!(refs(&options.http_clients), tags(&[(Outbound, "proxy")]));
    assert_eq!(
        refs(&options.inbounds[0]),
        tags(&[(NetworkNamespace, "ns1"), (Inbound, "in2")])
    );
    assert_eq!(refs(&options.inbounds[1]), tags(&[]));
    assert_eq!(
        refs(&options.outbounds[0]),
        tags(&[(DnsServer, "dns-local")])
    );
    assert_eq!(
        refs(&options.outbounds[1]),
        tags(&[(Outbound, "direct"), (NetworkNamespace, "ns1")])
    );
    let route = options.route.as_ref().unwrap();
    assert_eq!(
        refs(&route.rules),
        tags(&[
            (Inbound, "in"),
            (RuleSet, "geo"),
            (Outbound, "proxy"),
            (Inbound, "in2"),
            (RuleSet, "geo2"),
            (Outbound, "direct")
        ])
    );
    assert_eq!(
        refs(&route.rule_set),
        tags(&[(HttpClient, "hc"), (Outbound, "direct")])
    );
    let dns = options.dns.as_ref().unwrap();
    assert_eq!(refs(&dns.raw.servers[1]), tags(&[(Outbound, "proxy")]));
    assert_eq!(
        refs(dns),
        tags(&[
            (Outbound, "proxy"),
            (RuleSet, "geo"),
            (DnsServer, "dns-local"),
            (DnsServer, "dns-remote")
        ])
    );
    let all = refs(&options);
    assert!(all.contains(&(Outbound, "select".to_string())));
    assert!(all.contains(&(DnsServer, "dns-remote".to_string())));
}
