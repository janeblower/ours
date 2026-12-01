//! Rule conditions modules add to the router's own: what a condition is and what it is matched
//! against. How a rule keeps the ones written in it is `ours-route-api`'s.

use std::net::IpAddr;
use std::sync::Arc;

use ours_codec::Result;
use ours_json::{Node, Value};

use crate::Metadata;
use crate::config::Scope;
use crate::route::Needs;

/// A condition of a rule, compiled for matching.
pub trait Condition: Send + Sync {
    /// Whether the connection or the query matches; called for each rule walked.
    fn matches(&self, subject: &Subject<'_>) -> bool;

    /// As logs and explanations write it: `process_name=[curl wget]`.
    fn describe(&self) -> &str;

    /// The condition on what is known of a connection before the process sees it; unknown
    /// leaves the connection to the process.
    fn decide(&self, _probe: &Probe<'_>) -> Truth {
        Truth::Unknown
    }

    /// What routing looks up before the rules are walked.
    fn needs(&self) -> Needs {
        Needs::default()
    }
}

/// What a rule is matched against: a connection, or a DNS query with the connection it came
/// with. The answer of a query is the router's own to match on.
#[derive(Clone, Copy)]
pub struct Subject<'a> {
    pub metadata: Option<&'a Metadata>,
    pub query: Option<Asked<'a>>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Subject<'static>>() == 32);

#[derive(Clone, Copy)]
pub struct Asked<'a> {
    /// The question's name without the final dot.
    pub name: &'a str,
    pub query_type: u16,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Asked<'static>>() == 24);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Truth {
    True,
    False,
    Unknown,
}

impl Truth {
    pub fn and(self, other: Truth) -> Truth {
        match (self, other) {
            (Truth::False, _) | (_, Truth::False) => Truth::False,
            (Truth::True, Truth::True) => Truth::True,
            _ => Truth::Unknown,
        }
    }

    pub fn or(self, other: Truth) -> Truth {
        match (self, other) {
            (Truth::True, _) | (_, Truth::True) => Truth::True,
            (Truth::False, Truth::False) => Truth::False,
            _ => Truth::Unknown,
        }
    }

    #[allow(
        clippy::should_implement_trait,
        reason = "inherent `not` is the three-valued negation, not `std::ops::Not`"
    )]
    pub fn not(self) -> Truth {
        match self {
            Truth::True => Truth::False,
            Truth::False => Truth::True,
            Truth::Unknown => Truth::Unknown,
        }
    }
}

/// What the domain conditions see.
#[derive(Clone, Copy, Debug)]
pub enum DomainProbe<'a> {
    Unknown,
    /// The connection has none: they are false.
    Absent,
    Known(&'a str),
}

/// What is known of a connection.
#[derive(Clone, Copy, Debug)]
pub struct Probe<'a> {
    pub address: Option<IpAddr>,
    pub tcp: Option<bool>,
    pub port: Option<u16>,
    pub source: Option<IpAddr>,
    pub domain: DomainProbe<'a>,
    pub inbound: Option<&'a str>,
}

/// The groups of conditions sing-box tells apart (`ruleMatchState`): conditions of one group
/// are alternatives, groups and conditions of their own must all match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    /// A condition of its own, which must match.
    Each,
    SourceAddress,
    SourcePort,
    DestinationAddress,
    /// `ip_cidr` and `ip_is_private`: destination addresses, or source ones in a rule-set
    /// matched with `rule_set_ip_cidr_match_source`.
    DestinationIp,
    DestinationPort,
}

/// Where a condition may be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Route,
    Dns,
}

/// A condition a module adds: `key` is its name in `match`, `decode` reads its value.
pub struct Entry {
    pub key: &'static str,
    pub group: Group,
    pub applies: &'static [Place],
    pub decode: fn(node: &Node, scope: &dyn Scope) -> Result<Arc<dyn Condition>>,
    /// The JSON Schema of the value.
    pub schema: fn() -> Value,
}
