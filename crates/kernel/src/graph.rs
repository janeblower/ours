//! Components of a configuration and the components each of them depends on.
//!
//! A component is what a reload can keep, rebuild or drop on its own: an inbound, an outbound, a
//! DNS server, a rule set and so on, plus singletons for the sections around them (the router is
//! the `route` section without its rule sets, the DNS router the `dns` section without its
//! servers). Its identity is its kind and its tag; a component without a tag is known by its
//! index, as sing-box itself names it.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};

use ours_api::config::{Blocks, Config, Part};
use ours_codec::{RefKind, Reference, References};
use ours_config::options::RouteOptions;
use ours_json::{Member, Value};

pub use ours_api::component::{ComponentId, ComponentKind};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    pub id: ComponentId,
    /// A hash of the component's own options as `format` writes them: equal options, however they
    /// were written, give an equal fingerprint.
    pub fingerprint: u64,
    pub dependencies: BTreeSet<ComponentId>,
    /// References naming no component; sing-box fails to start with any of them.
    pub unresolved: Vec<Reference>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Graph {
    components: BTreeMap<ComponentId, Component>,
}

struct Entry {
    id: ComponentId,
    options: Value,
    references: Vec<Reference>,
    defaults: Vec<RefKind>,
    implicit: Option<ComponentId>,
}

pub use ours_api::component::effective_tag;

/// An inbound or outbound is its blocks as their modules decoded them, without what a reload
/// applies in place.
fn of_blocks(id: ComponentId, blocks: &Blocks) -> Entry {
    let options = Value::Object(vec![
        Member::new(
            "type",
            Value::String(blocks.kind().unwrap_or_default().to_string()),
        ),
        Member::new("tag", Value::String(id.tag.clone())),
        Member::new("blocks", blocks.cold()),
    ]);
    Entry {
        id,
        options,
        references: blocks.references().cloned().collect(),
        defaults: Vec::new(),
        implicit: None,
    }
}

/// A component as the module that owns its section describes it.
fn of_part(part: &Part, sections: &Blocks) -> Entry {
    let mut options = vec![Member::new("part", part.cold.clone())];
    for (section, key) in &part.reads {
        if let Some(Value::Object(members)) = sections.canonical_of(section)
            && let Some(member) = members.iter().find(|member| member.key == *key)
        {
            options.push(Member::new(
                format!("{section}.{key}"),
                member.value.value.clone(),
            ));
        }
    }
    Entry {
        id: ComponentId::new(part.kind, part.name.clone()),
        options: Value::Object(options),
        references: part.references.clone(),
        defaults: part.defaults.clone(),
        implicit: None,
    }
}

fn fingerprint(options: &Value) -> u64 {
    let mut hasher = DefaultHasher::new();
    ours_json::to_string_pretty(options).hash(&mut hasher);
    hasher.finish()
}

impl Graph {
    pub fn build(config: &Config) -> Graph {
        use ComponentKind::*;
        let mut entries: Vec<Entry> = Vec::new();
        let singleton = |kind| ComponentId::singleton(kind);
        let first_outbound = config
            .outbounds
            .first()
            .map(|(name, _)| ComponentId::new(Outbound, effective_tag(name, 0)));
        // The kernel's own part of `route`: everything but the rules and the rule-sets, which
        // their module describes.
        let route = config
            .sections
            .get::<RouteOptions>("route")
            .cloned()
            .unwrap_or_default();
        for (_, decoded) in config.sections.entries() {
            entries.extend(
                decoded
                    .parts
                    .iter()
                    .map(|part| of_part(part, &config.sections)),
            );
        }
        for (index, (name, blocks)) in config.outbounds.iter().enumerate() {
            entries.push(of_blocks(
                ComponentId::new(Outbound, effective_tag(name, index)),
                blocks,
            ));
        }
        for (index, (name, blocks)) in config.inbounds.iter().enumerate() {
            entries.push(of_blocks(
                ComponentId::new(Inbound, effective_tag(name, index)),
                blocks,
            ));
        }
        // An endpoint is one component the kernel knows by both faces: the same blocks make a
        // reload keep or rebuild both together.
        for (name, blocks) in &config.endpoints {
            entries.push(of_blocks(ComponentId::new(Outbound, name.clone()), blocks));
            entries.push(of_blocks(ComponentId::new(Inbound, name.clone()), blocks));
        }
        for (name, blocks) in &config.rule_sets {
            let parts: Vec<&Part> = blocks
                .entries()
                .flat_map(|(_, decoded)| &decoded.parts)
                .collect();
            if parts.is_empty() {
                entries.push(of_blocks(ComponentId::new(RuleSet, name.clone()), blocks));
            }
            entries.extend(
                parts
                    .into_iter()
                    .map(|part| of_part(part, &config.sections)),
            );
        }
        // The router always exists; with no `final` it uses the first outbound.
        let mut route_references = Vec::new();
        route.references(&mut route_references);
        entries.push(Entry {
            id: singleton(Route),
            options: ours_codec::Encode::encode(&route),
            references: route_references,
            defaults: Vec::new(),
            implicit: if route.r#final.is_empty() {
                first_outbound.clone()
            } else {
                None
            },
        });
        // So does the DNS router, whether or not a module described one.
        entries.push(Entry {
            id: singleton(Dns),
            options: Value::Null,
            references: Vec::new(),
            defaults: Vec::new(),
            implicit: None,
        });

        // What several sections say of one component is one component.
        let mut merged: Vec<Entry> = Vec::new();
        for entry in entries {
            match merged.iter_mut().find(|known| known.id == entry.id) {
                Some(known) => {
                    known.options = Value::Array(vec![
                        std::mem::replace(&mut known.options, Value::Null).into(),
                        entry.options.into(),
                    ]);
                    known.references.extend(entry.references);
                    known.defaults.extend(entry.defaults);
                    known.implicit = known.implicit.take().or(entry.implicit);
                }
                None => merged.push(entry),
            }
        }
        let entries = merged;

        let known: BTreeSet<ComponentId> = entries.iter().map(|entry| entry.id.clone()).collect();
        let listed: Vec<ComponentId> = entries.iter().map(|entry| entry.id.clone()).collect();
        let kinds = |kind: RefKind| -> &'static [ComponentKind] {
            match kind {
                RefKind::Inbound => &[Inbound],
                RefKind::Outbound => &[Outbound],
                RefKind::DnsServer => &[DnsServer],
                RefKind::RuleSet => &[RuleSet],
                RefKind::NetworkNamespace => &[NetworkNamespace],
                RefKind::HttpClient => &[HttpClient],
            }
        };
        let resolve = |reference: &Reference| -> Option<ComponentId> {
            kinds(reference.kind)
                .iter()
                .map(|&kind| ComponentId::new(kind, reference.tag.clone()))
                .find(|id| known.contains(id))
        };
        // The default of a kind is the one a section names: `final` for outbounds, which is the
        // kernel's own. With none named it is the first.
        let named: Vec<Reference> = (!route.r#final.is_empty())
            .then(|| Reference {
                kind: RefKind::Outbound,
                tag: route.r#final.clone(),
            })
            .into_iter()
            .chain(
                config
                    .sections
                    .entries()
                    .flat_map(|(_, decoded)| decoded.defaults.iter().cloned()),
            )
            .collect();
        let default_of = |kind: RefKind| -> Option<ComponentId> {
            match named.iter().find(|reference| reference.kind == kind) {
                Some(reference) => resolve(reference),
                None => listed
                    .iter()
                    .find(|id| kinds(kind).first() == Some(&id.kind))
                    .cloned(),
            }
        };

        let mut components = BTreeMap::new();
        for entry in entries {
            let mut dependencies = BTreeSet::new();
            let mut unresolved = Vec::new();
            for reference in &entry.references {
                match resolve(reference) {
                    Some(id) if id != entry.id => {
                        dependencies.insert(id);
                    }
                    None => unresolved.push(reference.clone()),
                    // A component naming itself can never answer: the same as naming nothing.
                    Some(_) => unresolved.push(reference.clone()),
                }
            }
            dependencies.extend(entry.defaults.iter().filter_map(|&kind| default_of(kind)));
            dependencies.extend(entry.implicit);
            dependencies.remove(&entry.id);
            let component = Component {
                id: entry.id.clone(),
                fingerprint: fingerprint(&entry.options),
                dependencies,
                unresolved,
            };
            components.insert(entry.id, component);
        }
        Graph { components }
    }

    pub fn get(&self, id: &ComponentId) -> Option<&Component> {
        self.components.get(id)
    }

    pub fn components(&self) -> impl Iterator<Item = &Component> {
        self.components.values()
    }

    pub fn contains(&self, id: &ComponentId) -> bool {
        self.components.contains_key(id)
    }

    /// Every component `id` depends on, directly or through others.
    pub fn transitive_dependencies(&self, id: &ComponentId) -> BTreeSet<ComponentId> {
        let mut seen = BTreeSet::new();
        let mut stack: Vec<&ComponentId> = self
            .get(id)
            .into_iter()
            .flat_map(|c| &c.dependencies)
            .collect();
        while let Some(next) = stack.pop() {
            if next != id && seen.insert(next.clone()) {
                stack.extend(self.get(next).into_iter().flat_map(|c| &c.dependencies));
            }
        }
        seen
    }
}
