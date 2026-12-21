//! The `dns` section as it is written, for the configuration's schema.

use ours_config::options::{DialerOptions, DomainResolveOptions};
use ours_config::schema::{
    any, block, condition, conditions, fields_of, list_of, map_of, object, one_of, reference, rule,
    string, strings, table_names, with,
};
use ours_dns_types::options::{
    AbstractDNSRouteActionOptions, DNSClientOptions, DNSTransportOptions, RawDNSOptions,
    RawDefaultDNSRule,
};
use ours_json::Value;

const DNS_RESPONSE_CONDITIONS: &[&str] = &[
    "ip_cidr",
    "ip_is_private",
    "ip_accept_any",
    "response_rcode",
    "response_answer",
    "response_ns",
    "response_extra",
    "match_response",
    "rule_set_ip_cidr_accept_empty",
];
/// Native kind and sing-box type of the upstreams whose value is the server.
const ADDRESSED_UPSTREAMS: &[(&str, &str)] = &[
    ("udp", "udp"),
    ("tcp", "tcp"),
    ("dot", "tls"),
    ("https", "https"),
    ("quic", "quic"),
    ("h3", "h3"),
];
const BLOCK_UPSTREAMS: &[&str] = &["local", "hosts", "mdns"];

/// An upstream's dialer: the legacy `domain_strategy` still applies to its own lookups.
fn upstream_dial() -> Value {
    ours_config::schema::dial(&["domain_resolver"])
}

fn bootstrap() -> Value {
    one_of(vec![
        string(),
        ours_config::schema::cache(with(
            fields_of::<DomainResolveOptions>(&["server"]),
            &[("upstream", string())],
        )),
    ])
}

fn upstream(skips: &[(&str, Value)]) -> Value {
    let dialer = fields_of::<DialerOptions>(&[]);
    let mut leaf: Vec<String> = Vec::new();
    let mut kinds: Vec<(&str, Value)> = Vec::new();
    for (key, kind) in ADDRESSED_UPSTREAMS {
        if let Some(table) = DNSTransportOptions::field_table(kind) {
            let mut without: Vec<&str> =
                vec!["server", "server_port", "tls", "domain_resolver", "detour"];
            without.extend(dialer.iter().map(String::as_str));
            leaf.extend(table_names(table, &without));
        }
        kinds.push((key, string()));
    }
    for kind in BLOCK_UPSTREAMS {
        if let Some(table) = DNSTransportOptions::field_table(kind) {
            let own: Vec<&str> = table
                .list
                .iter()
                .filter(|entry| entry.depth == 0)
                .map(|entry| entry.name)
                .collect();
            let mut without: Vec<&str> = vec!["domain_resolver"];
            without.extend(
                dialer
                    .iter()
                    .map(String::as_str)
                    .filter(|name| !own.contains(name)),
            );
            kinds.push((kind, block(table_names(table, &without))));
        }
    }
    leaf.sort();
    leaf.dedup();
    kinds.extend([
        ("via", string()),
        ("bootstrap", bootstrap()),
        ("tls", reference("tls")),
        ("dial", upstream_dial()),
    ]);
    kinds.extend(skips.iter().cloned());
    with(leaf, &kinds)
}

/// The `dns` section.
pub fn dns(decoders: &ours_api::config::Decoders) -> Value {
    let actions = one_of(vec![
        strings(&["fakeip"]),
        object(&[(
            "options",
            ours_config::schema::cache(block(fields_of::<AbstractDNSRouteActionOptions>(&[]))),
        )]),
    ]);
    // The options of filter modules that keep an upstream's or a rule's queries from them.
    let skips: Vec<(&str, Value)> = decoders
        .extensions(ours_dns_types::filter::POINT)
        .map(|(key, _)| (key, any()))
        .collect();
    let mut target = vec![
        ("upstream", string()),
        ("block", strings(&["default", "drop"])),
    ];
    target.extend(skips.iter().cloned());
    let targets = one_of(vec![strings(&["block"]), object(&target)]);
    let mut fields =
        fields_of::<RawDefaultDNSRule>(&["invert", "extensions", "rule_set_ipcidr_match_source"]);
    fields.retain(|name| !DNS_RESPONSE_CONDITIONS.contains(&name.as_str()));
    let cache_fields = [
        "cache_capacity",
        "optimistic",
        "disable_cache",
        "disable_expire",
        "independent_cache",
    ];
    let mut rest = fields_of::<RawDNSOptions>(&["servers", "rules", "final"]);
    rest.extend(fields_of::<DNSClientOptions>(&cache_fields));
    rest.retain(|name| !cache_fields.contains(&name.as_str()));
    with(
        rest,
        &[
            ("upstreams", map_of(upstream(&skips))),
            ("bootstrap", bootstrap()),
            ("fakeip", block(vec!["inet4".into(), "inet6".into()])),
            ("listen", one_of(vec![string(), list_of(string())])),
            (
                "rules",
                list_of(rule(
                    condition(fields, &conditions(decoders, ours_api::rules::Place::Dns)),
                    actions,
                    targets,
                )),
            ),
            ("final", object(&[("upstream", string())])),
            (
                "cache",
                block(vec![
                    "capacity".into(),
                    "optimistic".into(),
                    "disabled".into(),
                    "disable_expire".into(),
                ]),
            ),
        ],
    )
}
