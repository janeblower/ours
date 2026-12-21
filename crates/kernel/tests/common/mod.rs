//! The kernel is tested apart from the configuration loader: these tests write sections as their types decode them
//! and hand each entity the blocks a loader would have decoded for it.

use std::sync::Arc;

use ours_api::ComponentKind;
use ours_api::config::{Blocks, Config, Decoded, Part};
use ours_codec::{Fields, RefKind, Reference, References};
use ours_config::options::{DialerOptions, RouteOptions};
use ours_dns_types::options::DNSOptions;
use ours_dns_types::options::DNSTransportOptions;
use ours_http_config::HTTPClient;
use ours_json::{Member, Node, Value};
use ours_mod_dial::NetworkNamespace;

/// What an entity names other components by: the members every protocol has for it.
fn references(members: &[Member], outbound: bool) -> Vec<Reference> {
    let text = |node: &Node| match &node.value {
        Value::String(tag) if !tag.is_empty() => Some(tag.clone()),
        _ => None,
    };
    members
        .iter()
        .filter_map(|member| {
            let (kind, tag) = match member.key.as_str() {
                "detour" => (
                    if outbound {
                        RefKind::Outbound
                    } else {
                        RefKind::Inbound
                    },
                    text(&member.value)?,
                ),
                "netns" => (RefKind::NetworkNamespace, text(&member.value)?),
                "outbounds" | "default" => return None,
                "domain_resolver" => match &member.value.value {
                    Value::Object(resolver) => (
                        RefKind::DnsServer,
                        text(&resolver.iter().find(|field| field.key == "server")?.value)?,
                    ),
                    _ => (RefKind::DnsServer, text(&member.value)?),
                },
                _ => return None,
            };
            Some(Reference { kind, tag })
        })
        .collect()
}

/// The blocks of one entity as these tests write it, sing-box's way: its members as the
/// protocol block, and for an outbound the dialer members among them as the `dial` block. The
/// kernel reads the names and what the entity refers to, not the protocol's own members.
fn blocks(kind: &str, mut members: Vec<Member>, outbound: bool) -> Blocks {
    let mut references = references(&members, outbound);
    if kind == "selector" {
        let group: Group = ours_codec::decode_new(
            &Node::new(Value::Object(members.clone())),
            &mut ours_codec::Cx::new(),
        )
        .unwrap();
        group.references(&mut references);
    }
    let reload = members
        .iter()
        .position(|member| member.key == "reload")
        .map(|index| members.remove(index));
    let dialer = DialerOptions::field_table();
    let (dial, rest): (Vec<_>, Vec<_>) = members
        .into_iter()
        .partition(|member| outbound && dialer.names().any(|name| name == member.key));
    let protocol = Decoded {
        value: Arc::new(()),
        canonical: Value::Object(rest),
        references,
        cold: None,
        written: Vec::new(),
        gives: Vec::new(),
        parts: Vec::new(),
        defaults: Vec::new(),
    };
    let mut blocks = Blocks::of(kind, protocol);
    if let Some(reload) = reload {
        // What a reload does to connections rebuilds nothing: the block has no cold form.
        let policy: ours_api::options::ReloadPolicy =
            ours_codec::decode_new(&reload.value, &mut ours_codec::Cx::new()).unwrap();
        blocks.insert("reload", Decoded::new(policy).hot());
    }
    if !dial.is_empty() {
        blocks.insert(
            "dial",
            Decoded::of::<DialerOptions>(&Node::new(Value::Object(dial))).unwrap(),
        );
    }
    blocks
}

/// The servers and the DNS router, as the DNS module describes them.
fn dns_parts(dns: &DNSOptions) -> Vec<Part> {
    let tag = |index: usize| {
        if dns.raw.servers[index].tag.is_empty() {
            index.to_string()
        } else {
            dns.raw.servers[index].tag.clone()
        }
    };
    let mut parts: Vec<Part> = dns
        .raw
        .servers
        .iter()
        .enumerate()
        .map(|(index, server)| {
            let mut part = Part::of(ComponentKind::DnsServer, tag(index), server);
            if matches!(&server.options, Some(DNSTransportOptions::Local(local)) if !local.neighbor_domain.is_empty()) {
                part.reads.push(("route", "dhcp_lease_files"));
            }
            part
        })
        .collect();
    let mut router = dns.clone();
    router.raw.servers.clear();
    let mut part = Part::of(ComponentKind::Dns, "", &router);
    if dns.raw.r#final.is_empty() && !dns.raw.servers.is_empty() {
        part.references.push(ours_codec::Reference {
            kind: ours_codec::RefKind::DnsServer,
            tag: tag(0),
        });
    }
    parts.push(part);
    parts
}

/// A group as these tests write it: to the kernel it is a name and the outbounds it names.
#[derive(ours_codec::Options, Clone, Default)]
struct Group {
    #[config(rename = "type", always)]
    type_name: String,
    tag: String,
    #[config(always)]
    #[config(reference = "outbound")]
    outbounds: Vec<String>,
}

/// The inbounds or the outbounds of the document, each by its tag.
fn entities(json: &str, key: &str, outbound: bool) -> Vec<(String, Blocks)> {
    let root = ours_json::parse(json.as_bytes()).unwrap();
    let Value::Object(members) = &root.value else {
        return Vec::new();
    };
    let Some(Value::Array(items)) = members
        .iter()
        .find(|member| member.key == key)
        .map(|member| &member.value.value)
    else {
        return Vec::new();
    };
    items
        .iter()
        .map(|item| {
            let Value::Object(members) = &item.value else {
                panic!("{key}: not an object")
            };
            let text = |key: &str| {
                members
                    .iter()
                    .find(|member| member.key == key)
                    .and_then(|member| match &member.value.value {
                        Value::String(text) => Some(text.clone()),
                        _ => None,
                    })
            };
            (
                text("tag").unwrap_or_default(),
                blocks(&text("type").expect("a type"), members.clone(), outbound),
            )
        })
        .collect()
}

/// One member of the document, as its type decodes it.
fn section<T: ours_codec::Decode + Default>(json: &str, key: &str) -> T {
    ours_codec::section(json.as_bytes(), key).unwrap()
}

/// A document of sections as a loader would have handed it over.
#[allow(dead_code, reason = "not every test file builds an instance")]
pub fn options(json: impl AsRef<str>) -> Config {
    let json = json.as_ref();
    let inbounds = entities(json, "inbounds", false);
    let outbounds = entities(json, "outbounds", true);
    let mut rule_sets = Vec::new();
    let mut sections = Blocks::new();
    if let Some(log) = section::<Option<ours_config::options::LogOptions>>(json, "log") {
        sections.insert("log", Decoded::new(log).whole(ComponentKind::Log));
    }
    if let Some(dns) = section::<Option<DNSOptions>>(json, "dns") {
        let mut decoded = Decoded::new(dns.clone());
        decoded.parts = dns_parts(&dns);
        sections.insert("dns", decoded);
    }
    if let Some(ntp) = section::<Option<ours_mod_ntp::NTPOptions>>(json, "ntp") {
        sections.insert("ntp", Decoded::new(ntp).whole(ComponentKind::Ntp));
    }
    if let Some(cache) = section::<Option<ours_config::options::CacheFileOptions>>(json, "cache") {
        let cache = ours_config::options::CacheFileOptions {
            enabled: true,
            ..cache
        };
        sections.insert("cache", Decoded::new(cache).whole(ComponentKind::Cache));
    }
    sections.insert(
        "network_namespaces",
        Decoded::new(section::<Vec<NetworkNamespace>>(json, "network_namespaces"))
            .each::<NetworkNamespace>(ComponentKind::NetworkNamespace, |namespace| &namespace.tag),
    );
    sections.insert(
        "http_clients",
        Decoded::new(section::<Vec<HTTPClient>>(json, "http_clients"))
            .each::<HTTPClient>(ComponentKind::HttpClient, |client| &client.tag),
    );
    let mut written = section::<Option<ours_mod_router::options::RouteRules>>(json, "route");
    let route: Option<RouteOptions> = written.as_ref().map(|written| written.options.clone());
    if let Some(written) = &mut written {
        if !written.rules.is_empty() {
            sections.insert(
                "route.rules",
                Decoded::new(written.rules.clone()).whole(ComponentKind::Route),
            );
        }
        for rule_set in &mut written.rule_set {
            let kind = if rule_set.type_name.is_empty() {
                "inline".to_string()
            } else {
                rule_set.type_name.clone()
            };
            let remote = &rule_set.remote_options;
            let by_default = kind == "remote"
                && remote
                    .http_client
                    .as_ref()
                    .is_none_or(|client| client.is_empty())
                && remote.download_detour.is_empty();
            let mut decoded = Decoded::new(rule_set.clone());
            decoded.parts = rule_set
                .tag
                .iter()
                .map(|tag| {
                    let mut part = Part::of(ComponentKind::RuleSet, tag.clone(), &*rule_set);
                    if by_default {
                        part.defaults.push(ours_codec::RefKind::HttpClient);
                    }
                    part
                })
                .collect();
            rule_sets.extend(
                rule_set
                    .tag
                    .iter()
                    .map(|tag| (tag.clone(), Blocks::of(&kind, decoded.clone()))),
            );
        }
    }
    if let Some(route) = &route {
        sections.insert("route", Decoded::new(route.clone()));
        if !route.default_http_client.is_empty() {
            let mut decoded = Decoded::new(route.default_http_client.clone());
            decoded.defaults.push(ours_codec::Reference {
                kind: ours_codec::RefKind::HttpClient,
                tag: route.default_http_client.clone(),
            });
            sections.insert("route.default_http_client", decoded);
        }
    }
    if let Some(certificate) =
        section::<Option<ours_mod_tls::CertificateOptions>>(json, "certificate")
    {
        sections.insert(
            "certificate",
            Decoded::new(certificate).whole(ComponentKind::Certificate),
        );
    }
    if let Some(reload) = section::<Option<ours_config::options::ReloadOptions>>(json, "reload") {
        sections.insert("reload", Decoded::new(reload));
    }
    Config {
        sections,
        inbounds,
        outbounds,
        endpoints: Vec::new(),
        rule_sets,
    }
}
