//! What the DNS rules are to the DNS router: the router walks them as sing-box 1.14.4 does
//! (`dns/router.go`), the rules themselves are matched elsewhere, behind [`Rules`].

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use ours_api::Metadata;
use ours_api::options::DomainStrategy;

use crate::client::{QueryOptions, Subnet, rcode_name, record_string};
use crate::message::{Message, Question, Record};

pub const LEGACY_ADDRESS_FILTER: &str =
    "legacy address filter fields in DNS rules are deprecated, match the response instead";
pub const LEGACY_RULE_STRATEGY: &str =
    "legacy `strategy` DNS rule action option is deprecated, use rule items instead";

/// What rules set for the query they route.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RouteOptions {
    /// Legacy: only rules of the legacy mode set it.
    pub strategy: DomainStrategy,
    pub disable_cache: bool,
    pub disable_optimistic_cache: bool,
    pub rewrite_ttl: Option<u32>,
    pub timeout: Option<Duration>,
    pub client_subnet: Option<Subnet>,
    pub remove_client_subnet: bool,
}

impl RouteOptions {
    /// sing-box's `applyDNSRouteOptions`; the strategy only in legacy mode.
    pub fn apply(&self, options: &mut QueryOptions, legacy: bool) {
        if legacy && self.strategy != DomainStrategy::AsIs {
            options.strategy = self.strategy;
        }
        if self.disable_cache {
            options.disable_cache = true;
        }
        if self.disable_optimistic_cache {
            options.disable_optimistic_cache = true;
        }
        if self.rewrite_ttl.is_some() {
            options.rewrite_ttl = self.rewrite_ttl;
        }
        if self.timeout.is_some() {
            options.timeout = self.timeout;
        }
        if self.client_subnet.is_some() {
            options.client_subnet = self.client_subnet;
            options.remove_client_subnet = false;
        }
        if self.remove_client_subnet {
            options.client_subnet = None;
            options.remove_client_subnet = true;
        }
    }

    fn descriptions(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.disable_cache {
            out.push("disable-cache".to_string());
        }
        if self.disable_optimistic_cache {
            out.push("disable-optimistic-cache".to_string());
        }
        if let Some(ttl) = self.rewrite_ttl {
            out.push(format!("rewrite-ttl={ttl}"));
        }
        if let Some(timeout) = self.timeout {
            out.push(format!("timeout={}", ours_api::route::go_duration(timeout)));
        }
        if let Some(subnet) = self.client_subnet {
            out.push(format!("client-subnet={subnet}"));
        }
        if self.remove_client_subnet {
            out.push("remove-client-subnet".to_string());
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Route {
        server: String,
        speculative: bool,
        options: RouteOptions,
    },
    RouteOptions(RouteOptions),
    /// Asks `server` and keeps the answer for later rules, under `tag` or as the one without.
    Evaluate {
        server: String,
        tag: String,
        speculative: bool,
        options: RouteOptions,
    },
    /// Answers with what an evaluation got.
    Respond,
    /// Refuses the query, or drops it.
    Reject {
        drop: bool,
    },
    Predefined {
        rcode: u16,
        answer: Vec<Record>,
        ns: Vec<Record>,
        extra: Vec<Record>,
    },
    /// Labels a client's query: it is resolved on, and its addresses are answered from the
    /// pool of the fakeip `server`. Lookups of the proxy itself ignore it.
    FakeIp {
        server: String,
    },
}

impl Action {
    /// A predefined response to `query`: records named `*.suffix` take the question's name
    /// when it ends with that suffix.
    pub fn predefined(
        rcode: u16,
        answer: &[Record],
        ns: &[Record],
        extra: &[Record],
        query: &Message,
    ) -> Message {
        let mut response = crate::response::status(query, rcode);
        let question = query.questions.first();
        let rewrite = |records: &[Record]| -> Vec<Record> {
            records
                .iter()
                .map(|record| rewrite_wildcard(record, question))
                .collect()
        };
        response.answers = rewrite(answer);
        response.authorities = rewrite(ns);
        response.additionals = rewrite(extra);
        response
    }
}

fn rewrite_wildcard(record: &Record, question: Option<&Question>) -> Record {
    let mut record = record.clone();
    let name = record.name.to_string();
    if let (Some(rest), Some(question)) = (name.strip_prefix('*'), question)
        && question.name.to_string().ends_with(rest)
    {
        record.name = question.name.clone();
    }
    record
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let route = |f: &mut fmt::Formatter<'_>,
                     name: &str,
                     server: &str,
                     speculative: bool,
                     options: &RouteOptions| {
            let mut parts = vec![server.to_string()];
            if speculative {
                parts.push("speculative".to_string());
            }
            parts.extend(options.descriptions());
            write!(f, "{name}({})", parts.join(","))
        };
        match self {
            Action::Route {
                server,
                speculative,
                options,
            } => route(f, "route", server, *speculative, options),
            Action::Evaluate {
                server,
                speculative,
                options,
                ..
            } => route(f, "evaluate", server, *speculative, options),
            Action::RouteOptions(options) => {
                write!(f, "route-options({})", options.descriptions().join(","))
            }
            Action::Respond => f.write_str("respond"),
            Action::FakeIp { server } => write!(f, "fakeip({server})"),
            Action::Reject { drop: false } => f.write_str("reject"),
            Action::Reject { drop: true } => f.write_str("reject(drop)"),
            Action::Predefined {
                rcode,
                answer,
                ns,
                extra,
            } => {
                let mut parts = vec![rcode_name(*rcode)];
                parts.extend(answer.iter().chain(ns).chain(extra).map(record_string));
                write!(f, "predefined({})", parts.join(","))
            }
        }
    }
}

/// A DNS rule as the router needs to know it, beside its conditions.
#[derive(Clone, Debug)]
pub struct Rule {
    pub action: Action,
    /// The conditions as sing-box writes them in its logs.
    pub description: String,
    /// The evaluations its conditions match the answers of, by tag.
    pub response_tags: Vec<String>,
    /// Whether its conditions match the answer of the last evaluation without a tag.
    pub response_anonymous: bool,
    /// For a default rule, the tag of its own `match_response`.
    pub response_tag: Option<String>,
    pub race: bool,
}

/// Reads the `match` of a DNS rule into a rule without an action: the conditions are those of
/// the module that compiles them.
pub type ReadConditions = fn(
    node: &ours_json::Node,
    scope: &dyn ours_api::config::Scope,
) -> ours_codec::Result<crate::options::DNSRule>;

/// What a query is matched by.
#[derive(Clone, Debug, Default)]
pub struct Query<'a> {
    /// The connection the query came with, or the one an address is looked up for.
    pub metadata: Option<&'a Metadata>,
    /// The question's name without the final dot.
    pub domain: String,
    pub query_type: u16,
    /// 4 or 6 for an address query of that family, else what the connection went to.
    pub ip_version: u8,
    pub client_subnet: Option<Subnet>,
    pub dnssec: bool,
    /// The outbound an address is looked up for.
    pub outbound: Option<&'a str>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Query<'static>>() == 72);

/// The answers of the evaluations so far: `None` for one that failed.
#[derive(Clone, Copy, Debug, Default)]
pub struct Responses<'a> {
    pub anonymous: Option<&'a Message>,
    pub named: Option<&'a HashMap<String, Option<Message>>>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Responses<'static>>() == 16);

/// How the rules are walked, once the rule-sets they refer to are loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mode {
    /// The deprecated mode, where address conditions filter the answer of the rule's server.
    pub legacy: bool,
    pub warnings: Vec<String>,
    /// Whether the legacy mode comes from address conditions, as opposed to rule strategies.
    pub legacy_address_filter: bool,
    pub legacy_strategy: bool,
}

/// Compiled DNS rules, in order.
/// Compiles DNS rules against rule-sets.
pub type Compile = fn(
    &[crate::options::DNSRule],
    &HashMap<String, std::sync::Arc<dyn ours_api::RuleSet>>,
) -> Result<std::sync::Arc<dyn Rules>, String>;

/// The DNS rule compiler, which the module of the route rules publishes for the DNS module.
pub struct Compiler(pub Compile);

pub trait Rules: Send + Sync {
    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn rule(&self, index: usize) -> &Rule;

    /// Whether rule `index` matches; a rule that matches answers looks at the one it names.
    /// With `why`, also says on what it matched or failed.
    fn matches(
        &self,
        index: usize,
        query: &Query<'_>,
        responses: Responses<'_>,
        why: Option<&mut String>,
    ) -> bool;

    /// Legacy mode: whether the rule matches leaving its address conditions for the answer.
    fn pre_match(&self, index: usize, query: &Query<'_>, why: Option<&mut String>) -> bool;

    /// Legacy mode: whether the rule has address conditions that filter answers.
    fn with_address_limit(&self, index: usize) -> bool;

    /// Legacy mode: whether an answer passes the rule's address conditions.
    fn match_address_limit(&self, index: usize, query: &Query<'_>, response: &Message) -> bool;

    /// The mode by the rule-sets as they are now; an error when the rules cannot run so.
    fn mode(&self) -> Result<Mode, String>;

    /// Whether rule `index` matches against the rule-set `tag`.
    fn uses_rule_set(&self, _index: usize, _tag: &str) -> bool {
        false
    }
}

/// The options of a lookup that a `resolve` action or an outbound's `domain_resolver` sets.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LookupOptions {
    /// A server to ask directly, bypassing the rules.
    pub server: Option<String>,
    pub query: QueryOptions,
}

/// No DNS rules: for builds without a router. A configuration with DNS rules fails.
pub fn no_rules(
    rules: &[crate::options::DNSRule],
    _rule_sets: &HashMap<String, std::sync::Arc<dyn ours_api::RuleSet>>,
) -> Result<std::sync::Arc<dyn Rules>, String> {
    if rules.is_empty() {
        Ok(std::sync::Arc::new(NoRules))
    } else {
        Err("DNS rules are not built in".to_string())
    }
}

struct NoRules;

impl Rules for NoRules {
    fn len(&self) -> usize {
        0
    }

    fn rule(&self, _index: usize) -> &Rule {
        unreachable!("there are no rules")
    }

    fn matches(
        &self,
        _index: usize,
        _query: &Query<'_>,
        _responses: Responses<'_>,
        _why: Option<&mut String>,
    ) -> bool {
        false
    }

    fn pre_match(&self, _index: usize, _query: &Query<'_>, _why: Option<&mut String>) -> bool {
        false
    }

    fn with_address_limit(&self, _index: usize) -> bool {
        false
    }

    fn match_address_limit(&self, _index: usize, _query: &Query<'_>, _response: &Message) -> bool {
        false
    }

    fn mode(&self) -> Result<Mode, String> {
        Ok(Mode {
            legacy: false,
            warnings: Vec::new(),
            legacy_address_filter: false,
            legacy_strategy: false,
        })
    }
}
