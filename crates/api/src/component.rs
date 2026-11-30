//! What a configuration is made of, by kind and tag: the identity a reload compares by.

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ComponentKind {
    Log,
    Ntp,
    Certificate,
    Cache,
    NetworkNamespace,
    HttpClient,
    Outbound,
    Inbound,
    DnsServer,
    Dns,
    RuleSet,
    Route,
    /// A kind a module declares without a corresponding built-in reference type.
    Other(&'static str),
}

impl ComponentKind {
    pub fn name(&self) -> &'static str {
        match self {
            ComponentKind::Log => "log",
            ComponentKind::Ntp => "ntp",
            ComponentKind::Certificate => "certificate",
            ComponentKind::Cache => "cache",
            ComponentKind::NetworkNamespace => "network-namespace",
            ComponentKind::HttpClient => "http-client",
            ComponentKind::Outbound => "outbound",
            ComponentKind::Inbound => "inbound",
            ComponentKind::DnsServer => "dns-server",
            ComponentKind::Dns => "dns",
            ComponentKind::RuleSet => "rule-set",
            ComponentKind::Route => "route",
            ComponentKind::Other(name) => name,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ComponentId {
    pub kind: ComponentKind,
    /// Empty for the singletons.
    pub tag: String,
}

impl ComponentId {
    pub fn new(kind: ComponentKind, tag: impl Into<String>) -> Self {
        ComponentId {
            kind,
            tag: tag.into(),
        }
    }

    pub fn singleton(kind: ComponentKind) -> Self {
        ComponentId {
            kind,
            tag: String::new(),
        }
    }
}

impl fmt::Display for ComponentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.tag.is_empty() {
            f.write_str(self.kind.name())
        } else {
            write!(f, "{}[{}]", self.kind.name(), self.tag)
        }
    }
}

/// The tag a component goes by: its own, or its index when it has none, as sing-box names it.
pub fn effective_tag(tag: &str, index: usize) -> String {
    if tag.is_empty() {
        index.to_string()
    } else {
        tag.to_string()
    }
}
