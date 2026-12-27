//! The module's Admin API, under `/api/v1/adblock/`: state, statistics, the query log, and the
//! controls that change no configuration — pause, stop, update lists, check a name.

use ours_api::lock;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::UNIX_EPOCH;

use ours_json::{Member, Node, Value};

use crate::engine::{Engine, Verdict};
use crate::querylog::{Entry, Reason};
use crate::rules::{self, Rewrite};
use crate::runtime::{Shared, now};
use crate::stats::Outcome;
use crate::syntax::{BlockResponse, Source};
use ours_api::{Metadata, Network};
use ours_dns_types::options::DNSRCode;

pub struct Endpoints(pub Arc<Shared>);

fn text(value: impl ToString) -> Value {
    Value::String(value.to_string())
}

fn number(value: u64) -> Value {
    Value::Number(value.into())
}

fn object(members: Vec<(&str, Value)>) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(key, value)| Member::new(key, value))
            .collect(),
    )
}

fn array(values: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(values.into_iter().map(Node::new).collect())
}

fn field<'a>(body: &'a Value, key: &str) -> Option<&'a Value> {
    match body {
        Value::Object(members) => members
            .iter()
            .rev()
            .find(|member| member.key == key)
            .map(|member| &member.value.value),
        _ => None,
    }
}

fn field_text<'a>(body: &'a Value, key: &str) -> Option<&'a str> {
    match field(body, key) {
        Some(Value::String(value)) => Some(value),
        _ => None,
    }
}

fn field_number(body: &Value, key: &str) -> Option<u64> {
    match field(body, key) {
        Some(Value::Number(value)) => value.as_str().parse().ok(),
        Some(Value::String(value)) => value.parse().ok(),
        _ => None,
    }
}

/// `a=1&b=x` as pairs, `+` and `%XX` decoded.
fn query(text: &str) -> Vec<(String, String)> {
    let decode = |text: &str| -> String {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            match bytes[at] {
                b'+' => out.push(b' '),
                b'%' if let Some(byte) = bytes.get(at + 1..at + 3).and_then(|hex| {
                    u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
                }) =>
                {
                    out.push(byte);
                    at += 2;
                }
                byte => out.push(byte),
            }
            at += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(key), decode(value))
        })
        .collect()
}

/// The address of a list without what may be a secret: the name and password, and the query.
fn shown(url: &str) -> String {
    let url = url.split('#').next().unwrap_or_default();
    let (url, query) = match url.split_once('?') {
        Some((url, _)) => (url, "?…"),
        None => (url, ""),
    };
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    format!("{scheme}://{host}{path}{query}")
}

/// What `$dnsrewrite` rules answer: a code alone, or their records.
fn rewritten(rewrites: &[Rewrite]) -> String {
    let answer = |rewrite: &Rewrite| match rewrite {
        Rewrite::Rcode(code) => {
            let name = DNSRCode((*code).into()).name();
            name.map_or_else(|| code.to_string(), str::to_string)
        }
        Rewrite::Address(address) => address.to_string(),
        Rewrite::Cname(name) => name.to_string(),
    };
    let code = rewrites
        .iter()
        .find(|rewrite| matches!(rewrite, Rewrite::Rcode(_)));
    match code {
        Some(code) => answer(code),
        None => rewrites.iter().map(answer).collect::<Vec<_>>().join(", "),
    }
}

fn source(source: &Source) -> Value {
    match source {
        Source::Url { url, update, via } => object(vec![
            ("url", text(shown(url))),
            ("update", number(update.as_secs())),
            ("via", via.as_ref().map_or(Value::Null, text)),
        ]),
        Source::Path(path) => object(vec![("path", text(path.display()))]),
    }
}

impl Endpoints {
    /// Whether a query asked now is filtered.
    fn active(&self, engine: &Engine) -> bool {
        self.0.active(engine) && !self.0.no_dns.load(Ordering::Relaxed)
    }

    /// Whether the filter works, and with how many of the lists that are on.
    fn summary(&self, engine: &Engine) -> Vec<(&'static str, Value)> {
        let shared = &self.0;
        let paused = shared.paused_until.load(Ordering::Relaxed);
        let (mut loaded, mut total) = (0, 0);
        for (list, allow) in engine.options.every_list() {
            if list.enabled {
                total += 1;
                loaded += u64::from(
                    shared
                        .loaded_for(&list.source, allow)
                        .is_some_and(|loaded| loaded.compiled.load().is_some()),
                );
            }
        }
        vec![
            ("enabled", Value::Bool(engine.options.enabled)),
            ("active", Value::Bool(self.active(engine))),
            ("no_dns", Value::Bool(shared.no_dns.load(Ordering::Relaxed))),
            (
                "stopped",
                Value::Bool(shared.stopped.load(Ordering::Relaxed)),
            ),
            (
                "paused_until",
                if paused > now() {
                    number(paused)
                } else {
                    Value::Null
                },
            ),
            ("loaded", number(loaded)),
            ("total", number(total)),
        ]
    }

    fn status(&self) -> Value {
        let shared = &self.0;
        let Some(engine) = shared.engine() else {
            return object(vec![("configured", Value::Bool(false))]);
        };
        let options = &engine.options;
        let list = |name: &str,
                    kind: &str,
                    enabled: bool,
                    source_value: Value,
                    quoted: bool,
                    compiled: Option<&crate::list::Compiled>,
                    status: Option<crate::runtime::Status>| {
            let warnings = compiled
                .map(|compiled| {
                    array(compiled.warnings.iter().map(|warning| {
                        let (problem, what) = warning.problem();
                        // The name of an unknown modifier is a piece of the line too.
                        let what = what.filter(|_| quoted || problem != "modifier");
                        object(vec![
                            ("line", number(u64::from(warning.line))),
                            ("problem", text(problem)),
                            ("what", what.map_or(Value::Null, text)),
                            ("text", text(if quoted { &warning.text } else { "" })),
                        ])
                    }))
                })
                .unwrap_or(Value::Array(Vec::new()));
            let status = status.unwrap_or_default();
            object(vec![
                ("name", text(name)),
                ("kind", text(kind)),
                ("enabled", Value::Bool(enabled)),
                ("source", source_value),
                ("loaded", Value::Bool(compiled.is_some())),
                (
                    "rules",
                    number(compiled.map_or(0, |compiled| compiled.rules as u64)),
                ),
                (
                    "skipped",
                    number(compiled.map_or(0, |compiled| compiled.skipped as u64)),
                ),
                (
                    "bytes",
                    number(compiled.map_or(0, |compiled| compiled.heap_bytes() as u64)),
                ),
                (
                    "updated",
                    status
                        .updated
                        .and_then(|updated| updated.duration_since(UNIX_EPOCH).ok())
                        .map_or(Value::Null, |since| number(since.as_secs())),
                ),
                ("error", status.error.map_or(Value::Null, text)),
                ("updating", Value::Bool(status.updating)),
                ("next_try", status.next_try.map_or(Value::Null, number)),
                ("warnings", warnings),
            ])
        };
        let mut lists = Vec::new();
        for (entry, allow) in options.every_list() {
            let loaded = shared.loaded_for(&entry.source, allow);
            // Before the rules, which an update stores first: one shown as over shows its rules.
            let status = loaded.as_ref().map(|loaded| loaded.status());
            let compiled = loaded
                .as_ref()
                .and_then(|loaded| loaded.compiled.load_full());
            lists.push(list(
                &entry.name,
                kind(allow),
                entry.enabled,
                source(&entry.source),
                // A file may be any on the host, not a list at all.
                matches!(entry.source, Source::Url { .. }),
                compiled.as_deref(),
                status,
            ));
        }
        if let Some(rules) = engine.lists.iter().find(|list| &*list.name == crate::RULES) {
            lists.push(list(
                crate::RULES,
                "rules",
                true,
                array(options.rules.iter().map(text)),
                true,
                Some(&rules.compiled),
                None,
            ));
        }
        let clients = options.clients.iter().map(|client| {
            object(vec![
                ("name", text(&client.name)),
                (
                    "source",
                    array(
                        client
                            .sources
                            .iter()
                            .map(|(base, bits)| text(format!("{base}/{bits}"))),
                    ),
                ),
                ("inbound", array(client.inbounds.iter().map(text))),
                ("user", array(client.users.iter().map(text))),
                (
                    "lists",
                    client
                        .lists
                        .as_ref()
                        .map_or(Value::Null, |lists| array(lists.iter().map(text))),
                ),
                ("enabled", Value::Bool(client.enabled)),
            ])
        });
        let block_response = match &options.block_response {
            BlockResponse::NullIp => text("null_ip"),
            BlockResponse::NxDomain => text("nxdomain"),
            BlockResponse::Refused => text("refused"),
            BlockResponse::Addresses(addresses) => {
                object(vec![("ip", array(addresses.iter().map(text)))])
            }
        };
        let mut members = vec![("configured", Value::Bool(true))];
        members.extend(self.summary(&engine));
        members.extend([
            ("rules", number(engine.rules() as u64)),
            ("bytes", number(engine.heap_bytes() as u64)),
            ("block_response", block_response),
            ("blocked_ttl", number(u64::from(options.blocked_ttl))),
            ("check_answers", Value::Bool(options.check_answers)),
            ("enforce_on_route", Value::Bool(options.enforce_on_route)),
            ("retention", number(options.retention.as_secs())),
            (
                "stats_path",
                options
                    .path
                    .as_ref()
                    .map_or(Value::Null, |path| text(path.display())),
            ),
            ("log_size", number(options.log_size as u64)),
            (
                "log_file",
                options
                    .log_file
                    .as_ref()
                    .map_or(Value::Null, |path| text(path.display())),
            ),
            ("anonymize_client", Value::Bool(options.anonymize_client)),
            ("lists", array(lists)),
            ("clients", array(clients)),
        ]);
        object(members)
    }

    fn stats(&self, period: u64) -> Value {
        let summary = lock(&self.0.stats).summary(period, now());
        let pairs = |items: Vec<(String, u64)>| {
            array(
                items
                    .into_iter()
                    .map(|(name, count)| array([text(name), number(count)])),
            )
        };
        object(vec![
            ("total", number(summary.total)),
            ("blocked", number(summary.blocked)),
            ("allowed", number(summary.allowed)),
            ("rewritten", number(summary.rewritten)),
            ("cached", number(summary.cached)),
            ("micros", number(summary.micros)),
            ("bucket", number(summary.bucket)),
            (
                "series",
                array(summary.series.into_iter().map(|(start, total, blocked)| {
                    array([number(start), number(total), number(blocked)])
                })),
            ),
            ("top_queried", pairs(summary.top_queried)),
            ("top_blocked", pairs(summary.top_blocked)),
            (
                "top_clients",
                array(
                    summary
                        .top_clients
                        .into_iter()
                        .map(|(name, total, blocked)| {
                            array([text(name), number(total), number(blocked)])
                        }),
                ),
            ),
            ("lists", pairs(summary.lists)),
            (
                "upstreams",
                array(
                    summary
                        .upstreams
                        .into_iter()
                        .map(|(name, count, micros, skipped)| {
                            array([text(name), number(count), number(micros), number(skipped)])
                        }),
                ),
            ),
        ])
    }

    fn log(&self, filters: &[(String, String)]) -> Value {
        let get = |key: &str| {
            filters
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.as_str())
                .unwrap_or("")
        };
        let limit: usize = get("limit").parse().unwrap_or(200).min(5000);
        let search = get("search").trim().to_lowercase();
        let result = get("result");
        let client = get("client");
        let log = lock(&self.0.log);
        let wanted = |outcome: Outcome| match result {
            "" | "all" => true,
            "blocked" => outcome.blocked(),
            other => outcome.name() == other,
        };
        let contains = |text: &str| text.to_lowercase().contains(&search);
        let matches = |entry: &Entry| {
            wanted(entry.outcome)
                && (client.is_empty()
                    || &*entry.client == client
                    || entry.who.as_deref() == Some(client))
                && (search.is_empty()
                    || entry.name.contains(&search)
                    || entry.client.contains(&search)
                    || entry.who.as_deref().is_some_and(contains)
                    || entry.rule.as_deref().is_some_and(contains)
                    || entry.list.as_deref().is_some_and(contains))
        };
        let (mut entries, mut matched) = (Vec::new(), 0);
        for (id, entry) in log.entries().filter(|(_, entry)| matches(entry)) {
            matched += 1;
            if entries.len() < limit {
                entries.push(object(vec![
                    ("id", number(id)),
                    ("time", number(entry.time)),
                    ("client", text(&entry.client)),
                    ("who", entry.who.as_deref().map_or(Value::Null, text)),
                    ("name", text(&entry.name)),
                    ("qtype", text(ours_api::options::DNSQueryType(entry.qtype))),
                    ("result", text(entry.outcome.name())),
                    ("rule", entry.rule.as_deref().map_or(Value::Null, text)),
                    ("list", entry.list.as_deref().map_or(Value::Null, text)),
                    ("target", entry.target.as_deref().map_or(Value::Null, text)),
                    ("upstream", text(&entry.upstream)),
                    ("micros", number(entry.micros)),
                    ("cached", Value::Bool(entry.cached)),
                    ("reason", reason(entry.reason)),
                ]));
            }
        }
        let clients: std::collections::BTreeSet<&str> =
            log.entries().map(|(_, entry)| &*entry.client).collect();
        object(vec![
            ("entries", array(entries)),
            ("matched", number(matched)),
            ("clients", array(clients.into_iter().map(text))),
        ])
    }

    /// What the filter says of a name when it works, as `client`, an address or the name of a
    /// configured client, would be told.
    fn check(&self, body: &Value) -> Result<Value, String> {
        let engine = self.0.engine().ok_or("adblock is not configured")?;
        let asked = field_text(body, "domain").ok_or("missing string: domain")?;
        let domain = rules::host(asked).ok_or_else(|| format!("not a domain: {asked}"))?;
        let qtype = field_text(body, "qtype")
            .and_then(crate::rules::type_code)
            .unwrap_or(ours_dns_types::message::TYPE_A);
        let client = field_text(body, "client");
        let address: Option<IpAddr> = client
            .and_then(|client| client.parse().ok())
            .map(|address: IpAddr| address.to_canonical());
        let profile = match (field_text(body, "profile"), address) {
            (Some(name), _) => engine.profile_named(name),
            (None, Some(address)) => {
                let source = SocketAddr::new(address, 0);
                let destination = ours_api::Destination::Socket(source);
                engine.profile(Some(&Metadata::new(
                    "".into(),
                    "adblock",
                    Network::Udp,
                    source,
                    destination,
                )))
            }
            (None, None) => client.and_then(|name| engine.profile_named(name)),
        };
        let mut target = None;
        let (result, hit) = if profile.is_some_and(|profile| !profile.enabled) {
            ("not_checked", None)
        } else {
            match engine.verdict(&domain, qtype, address, profile) {
                Verdict::Pass => ("answered", None),
                Verdict::Allow(hit) => ("allowed", Some(hit)),
                Verdict::Block(hit) => ("blocked", Some(hit)),
                Verdict::Rewrite(hit, rewrites) => {
                    target = Some(rewritten(&rewrites));
                    ("rewritten", Some(hit))
                }
            }
        };
        let list = hit
            .as_ref()
            .and_then(|hit| engine.lists.get(hit.list))
            .map(|list| text(&*list.name));
        Ok(object(vec![
            ("domain", text(domain)),
            ("result", text(result)),
            ("rule", hit.map_or(Value::Null, |hit| text(hit.text))),
            ("list", list.unwrap_or(Value::Null)),
            ("target", target.map_or(Value::Null, text)),
            (
                "reason",
                reason((result == "not_checked").then_some(Reason::Client)),
            ),
            (
                "who",
                profile.map_or(Value::Null, |profile| text(&profile.name)),
            ),
            ("active", Value::Bool(self.active(&engine))),
        ]))
    }

    fn update(&self, body: &Value) -> Result<Value, String> {
        let name = field_text(body, "name").filter(|name| !name.is_empty());
        let wanted = field_text(body, "kind").filter(|kind| !kind.is_empty());
        if wanted.is_some_and(|wanted| wanted != kind(false) && wanted != kind(true)) {
            return Err("kind: expected block or allow".into());
        }
        let started = self.0.update(|list, allow| {
            name.is_none_or(|name| name == list.name)
                && wanted.is_none_or(|wanted| wanted == kind(allow))
        })?;
        match (name, started) {
            (Some(name), None) => Err(format!("no list `{name}`")),
            _ => Ok(object(vec![(
                "started",
                number(started.unwrap_or(0) as u64),
            )])),
        }
    }
}

/// How the API names a list that blocks and one that allows.
fn kind(allow: bool) -> &'static str {
    if allow { "allow" } else { "block" }
}

fn reason(reason: Option<Reason>) -> Value {
    reason.map_or(Value::Null, |reason| text(reason.name()))
}

impl ours_api::admin::Endpoints for Endpoints {
    fn get(&self, path: &str) -> Result<Value, String> {
        let (path, query_text) = path.split_once('?').unwrap_or((path, ""));
        let filters = query(query_text);
        match path {
            "status" => Ok(self.status()),
            "summary" => Ok(match self.0.engine() {
                Some(engine) => object(self.summary(&engine)),
                None => Value::Null,
            }),
            "stats" => {
                let period = filters
                    .iter()
                    .find(|(key, _)| key == "period")
                    .and_then(|(_, value)| value.parse().ok())
                    .unwrap_or(24 * 3600);
                Ok(self.stats(period))
            }
            "log" => Ok(self.log(&filters)),
            _ => Err("unknown endpoint".into()),
        }
    }

    fn post(&self, path: &str, body: &Value) -> Result<Value, String> {
        let shared = &self.0;
        match path {
            "pause" => {
                let minutes = field_number(body, "minutes").ok_or("missing number: minutes")?;
                // A longer pause is what `stop` is for.
                if minutes > 7 * 24 * 60 {
                    return Err("minutes: at most a week (10080); stop the blocking instead".into());
                }
                let until = if minutes == 0 {
                    0
                } else {
                    now() + minutes * 60
                };
                shared.paused_until.store(until, Ordering::Relaxed);
                tracing::info!(
                    "adblock: {}",
                    if minutes == 0 {
                        "resumed".to_string()
                    } else {
                        format!("paused for {minutes} min")
                    }
                );
                Ok(self.status())
            }
            "stop" => {
                let stopped = matches!(field(body, "stopped"), Some(Value::Bool(true)));
                shared.stopped.store(stopped, Ordering::Relaxed);
                if !stopped {
                    shared.paused_until.store(0, Ordering::Relaxed);
                }
                tracing::info!(
                    "adblock: {} at run time",
                    if stopped { "stopped" } else { "started" }
                );
                Ok(self.status())
            }
            "update" => self.update(body),
            "rule" => {
                let line = field_text(body, "text").ok_or("missing string: text")?;
                let (warning, comment) = rules::examine(line);
                let (problem, what) = warning.as_ref().map(rules::Warning::problem).unzip();
                Ok(object(vec![
                    ("problem", problem.map_or(Value::Null, text)),
                    ("what", what.flatten().map_or(Value::Null, text)),
                    ("comment", Value::Bool(comment)),
                ]))
            }
            "clear_stats" => {
                shared.clear()?;
                Ok(object(vec![("cleared", Value::Bool(true))]))
            }
            "check" => self.check(body),
            _ => Err("unknown endpoint".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shown_address_keeps_no_secret() {
        for (url, want) in [
            (
                "https://lists.example/a/base.txt",
                "https://lists.example/a/base.txt",
            ),
            (
                "https://user:secret@lists.example:8443/base.txt?token=secret#x",
                "https://lists.example:8443/base.txt?…",
            ),
            ("http://lists.example?token=a/b@c", "http://lists.example?…"),
        ] {
            assert_eq!(shown(url), want);
        }
    }

    #[test]
    fn a_query_string_decodes() {
        assert_eq!(
            query("search=a%2Eb+c&limit=5&x"),
            [
                ("search".into(), "a.b c".into()),
                ("limit".into(), "5".into()),
                ("x".into(), String::new())
            ]
        );
    }
}
