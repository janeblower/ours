//! What a module is to the kernel: its name, the modules it builds on and what it provides.
//!
//! A binary lists the modules it is built with; the kernel checks the list and builds a
//! configuration through what they provide. Inbounds and outbounds are built from the blocks their
//! modules decoded; the other factories still take the sing-box option types.

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use crate::config::{BlockDecoder, Blocks};

use crate::adapter::{Context, Inbound, Outbound, Outbounds, RuleSet};
use crate::dispatch::{DispatchControl, Routing};
use crate::dns::{Dns, DnsCell, DnsContext};
use crate::host::Host;
use crate::plan::Plan;
use crate::route::Rules;
use crate::services::Services;

pub struct Module {
    /// Unique in a binary; the feature that builds the module in, where it can be left out.
    pub name: &'static str,
    /// The modules whose points or services this one uses.
    pub requires: &'static [&'static str],
    pub provides: &'static [Provide],
}

pub enum Provide {
    /// An inbound type, by the key of its protocol block, which `decode` reads as written.
    Inbound {
        key: &'static str,
        decode: BlockDecoder,
        build: InboundFactory,
    },
    /// An outbound type, by the key of its protocol block.
    Outbound {
        key: &'static str,
        decode: BlockDecoder,
        build: OutboundFactory,
    },
    /// An endpoint type (sing-box's `endpoints`): one component that routes reach by its name as
    /// an outbound and that hands what arrives on it to the dispatcher as an inbound.
    Endpoint {
        key: &'static str,
        decode: BlockDecoder,
        build: EndpointFactory,
    },
    RuleSets(RuleSetFactory),
    Rules(RulesFactory),
    Dns(DnsFactory),
    /// What inbounds hand their connections to: exactly one module of a binary provides it.
    Dispatcher(DispatcherFactory),
    /// A part of the module that lives as long as the instance, across reloads.
    Unit(UnitFactory),
    /// A point other modules add variants to, such as `transport`.
    Point(&'static str),
    /// A variant of `point`, of the type the module that opens the point defines.
    Extension {
        point: &'static str,
        key: &'static str,
        value: &'static (dyn Any + Sync),
    },
    /// The blocks an inbound (`section: "inbounds"`) or outbound type takes besides its own; a
    /// type that declares none takes none of the blocks modules decode.
    Blocks {
        section: &'static str,
        key: &'static str,
        blocks: &'static [&'static str],
    },
    /// Variant `key` of the entity block `block`, which the module that opens the block as a point
    /// defines, decoded when the configuration loads.
    Block {
        block: &'static str,
        key: &'static str,
        decode: BlockDecoder,
    },
    /// A top-level section of the configuration, which the module decodes into its own value and
    /// its unit or factory takes back by the key. `kind` is the component the whole section is,
    /// if it is one; a section of several components names each in the parts it decodes.
    Section {
        key: &'static str,
        kind: Option<crate::component::ComponentKind>,
        decode: crate::config::SectionDecoder,
    },
    /// The entities a section stands for beside what is written: the listeners of `dns.listen`,
    /// the servers of subscriptions.
    Source {
        section: &'static str,
        expand: crate::config::Expand,
    },
    /// What the module asks of the rest of the configuration, checked when it loads.
    Check(crate::config::Check),
    /// A part of the configuration's JSON Schema, by the name it is referred to with; a top-level
    /// section's part is named by its key.
    Schema {
        name: &'static str,
        schema: crate::config::SchemaPart,
    },
    /// A source of rule-sets (`remote`, `file`, `inline`), decoded by the module whose
    /// `RuleSets` factory builds it.
    RuleSet {
        key: &'static str,
        decode: crate::config::SectionDecoder,
    },
    /// A condition of rules, by its key in `match`: a variant of the point `conditions`.
    Condition(crate::rules::Entry),
}

impl Provide {
    /// Where this goes and under which key: two modules of a binary must not provide the same.
    pub fn slot(&self) -> Option<(&'static str, &'static str)> {
        match self {
            Provide::Inbound { key, .. } => Some(("inbounds", key)),
            Provide::Outbound { key, .. } => Some(("outbounds", key)),
            Provide::Endpoint { key, .. } => Some(("endpoints", key)),
            Provide::RuleSets(_) => Some(("rule_sets", "")),
            Provide::Rules(_) => Some(("rules", "")),
            Provide::Dns(_) => Some(("dns", "")),
            Provide::Dispatcher(_) => Some(("dispatcher", "")),
            Provide::Point(name) => Some(("points", name)),
            Provide::Extension { point, key, .. } => Some((point, key)),
            Provide::Block { block, key, .. } => Some((block, key)),
            Provide::Section { key, .. } => Some(("sections", key)),
            Provide::RuleSet { key, .. } => Some(("rule_sets", key)),
            Provide::Schema { name, .. } => Some(("schemas", name)),
            Provide::Condition(entry) => Some(("conditions", entry.key)),
            Provide::Unit(_)
            | Provide::Blocks { .. }
            | Provide::Source { .. }
            | Provide::Check(_) => None,
        }
    }
}

impl Provide {
    /// What this adds to a point of another module: the point, the key and the variant. A
    /// block's variant is its [`BlockDecoder`](crate::config::BlockDecoder), for a module that
    /// builds the variant from options of its own.
    pub fn extension(
        &'static self,
    ) -> Option<(&'static str, &'static str, &'static (dyn Any + Sync))> {
        match self {
            Provide::Extension { point, key, value } => Some((*point, *key, *value)),
            Provide::Block { block, key, decode } => Some((*block, *key, decode)),
            Provide::Condition(entry) => Some(("conditions", entry.key, entry)),
            _ => None,
        }
    }
}

/// Builds a component from its decoded blocks, its protocol block among them.
pub type InboundFactory =
    fn(tag: &str, blocks: &Blocks, cx: &Context<'_>) -> Result<Arc<dyn Inbound>, String>;
pub type OutboundFactory =
    fn(tag: &str, blocks: &Blocks, cx: &Context<'_>) -> Result<Arc<dyn Outbound>, String>;
pub type EndpointFactory =
    fn(tag: &str, blocks: &Blocks, cx: &Context<'_>) -> Result<Endpoint, String>;

/// The two faces of an endpoint, which share its state: the kernel starts the inbound on every
/// shard and puts the outbound in the routing table under the endpoint's name.
#[derive(Clone)]
pub struct Endpoint {
    pub inbound: Arc<dyn Inbound>,
    pub outbound: Arc<dyn Outbound>,
}
/// Builds a rule-set from what its module decoded.
pub type RuleSetFactory = fn(
    tag: &str,
    blocks: &Blocks,
    outbounds: &Outbounds<'_>,
    cx: &Context<'_>,
) -> Result<Arc<dyn RuleSet>, String>;
/// Compiles the route rules, which their module decoded as the section `route.rules`.
pub type RulesFactory = fn(
    sections: &Blocks,
    rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
    host: Option<&Arc<dyn Host>>,
) -> Result<Arc<dyn Rules>, String>;
pub type DnsFactory = fn(
    sections: &Blocks,
    outbounds: &Outbounds<'_>,
    rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
    previous: Option<&Arc<dyn Dns>>,
    plan: &Plan,
    context: &DnsContext,
) -> Result<Arc<dyn Dns>, String>;
/// Builds the dispatcher of an instance from its first routing; what it publishes in
/// `services` the instance hands out by type.
pub type DispatcherFactory =
    fn(routing: Routing, services: &mut Services) -> Arc<dyn DispatchControl>;
pub type UnitFactory = fn() -> Box<dyn Unit>;

/// The part of a module that keeps state across configurations: a certificate store watching
/// its files, a cache file, a clock service.
pub trait Unit: Send + Sync {
    /// Builds this unit's part of a configuration before its components, opening nothing a failed
    /// reload would have to undo; publishes in `build.services` what the components use.
    fn build(&self, build: &mut Build<'_>) -> Result<Box<dyn Stage>, String>;

    /// The instance stops.
    fn close(&self) {}
}

/// A unit's part of a configuration that is built and not yet running.
pub trait Stage: Send {
    /// The configuration runs: on its first start once DNS is up and before the inbounds open,
    /// on a reload once the inbounds have taken over. Called inside the first shard's runtime.
    fn commit(self: Box<Self>) {}
}

/// Nothing to commit.
pub struct Done;

impl Stage for Done {}

/// What a unit builds its part of a configuration from.
pub struct Build<'a> {
    /// The sections modules decoded; a module takes its own.
    pub sections: &'a Blocks,
    /// What changed against the configuration that runs; empty for the first.
    pub plan: &'a Plan,
    /// Whether a configuration runs already.
    pub reload: bool,
    /// Only checking the configuration: nothing is opened on disk or elsewhere, and what such a
    /// unit would publish may be missing.
    pub checking: bool,
    pub default_mark: u32,
    pub dns: &'a Arc<DnsCell>,
    pub host: Option<&'a Arc<dyn Host>>,
    pub services: &'a mut Services,
}

impl Build<'_> {
    /// The section `key` as its module decoded it; `None` when the configuration has none.
    pub fn section<T: Any>(&self, key: &str) -> Option<&T> {
        self.sections.get(key)
    }

    /// The context components are built in, with what units before this one published.
    pub fn context(&self) -> Context<'_> {
        Context {
            default_mark: self.default_mark,
            dns: self.dns,
            host: self.host,
            services: self.services,
        }
    }
}

/// The variants modules add to points, published for the modules that open the points.
#[derive(Default)]
pub struct Extensions {
    entries: Vec<(&'static str, &'static str, &'static (dyn Any + Sync))>,
}

impl Extensions {
    pub fn new(modules: &[&'static Module]) -> Extensions {
        let entries = modules
            .iter()
            .flat_map(|module| module.provides)
            .filter_map(Provide::extension)
            .collect();
        Extensions { entries }
    }

    /// The variant `key` of `point`, if a module of this build adds it and it is a `T`.
    pub fn get<T: Any>(&self, point: &str, key: &str) -> Option<&'static T> {
        let (_, _, value) = self
            .entries
            .iter()
            .find(|(p, k, _)| *p == point && *k == key)?;
        (*value as &dyn Any).downcast_ref()
    }

    /// The keys `point` has in this build.
    pub fn keys<'a>(&'a self, point: &'a str) -> impl Iterator<Item = &'static str> + 'a {
        self.entries
            .iter()
            .filter(move |(p, _, _)| *p == point)
            .map(|(_, key, _)| *key)
    }
}

/// A module of the workspace and what it provides, whether or not this binary is built with it:
/// for the error that tells a key left out of the build from one nothing provides.
pub struct Known {
    pub module: &'static str,
    /// `(point, key)` as [`Provide::slot`] gives them.
    pub provides: &'static [(&'static str, &'static str)],
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Variant(u8);

    static WS: Variant = Variant(1);

    const MODULE: Module = Module {
        name: "ws",
        requires: &["transport"],
        provides: &[Provide::Extension {
            point: "transport",
            key: "ws",
            value: &WS,
        }],
    };

    #[test]
    fn an_extension_is_found_by_point_key_and_type() {
        let extensions = Extensions::new(&[&MODULE]);
        assert_eq!(
            extensions.get::<Variant>("transport", "ws").map(|v| v.0),
            Some(1)
        );
        assert!(extensions.get::<u8>("transport", "ws").is_none());
        assert!(extensions.get::<Variant>("mux", "ws").is_none());
        assert_eq!(extensions.keys("transport").collect::<Vec<_>>(), ["ws"]);
    }

    #[test]
    fn a_block_variant_is_found_as_its_decoder() {
        static BLOCK: Module = Module {
            name: "ws",
            requires: &["transport"],
            provides: &[Provide::Block {
                block: "transport",
                key: "ws",
                decode: |_| Err(ours_codec::Error::new("ws")),
            }],
        };
        let extensions = Extensions::new(&[&BLOCK]);
        let decode = extensions
            .get::<crate::config::BlockDecoder>("transport", "ws")
            .unwrap();
        let node = ours_json::Node::new(ours_json::Value::Null);
        assert_eq!(decode(&node).err().unwrap().message, "ws");
    }
}
