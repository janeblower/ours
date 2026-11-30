//! What modules decode from the native configuration — sections, protocol blocks and the blocks
//! entities share — and the [`Config`] of them that the runtime takes.

use std::any::Any;
use std::fmt;
use std::sync::Arc;

use ours_json::{Member, Node, Value};

use ours_codec::{Cx, Decode, Encode, Error, Reference, References, Result};

use crate::component::ComponentKind;

/// A block as its module decoded it, and the value it was decoded from without positions, which
/// equal options give however they were written.
#[derive(Clone)]
pub struct Decoded {
    pub value: Arc<dyn Any + Send + Sync>,
    pub canonical: Value,
    /// The tags the block names, which the graph draws edges from.
    pub references: Vec<Reference>,
    /// `canonical` without what a reload applies in place; `None` when that is all of it.
    pub cold: Option<Value>,
    /// Where each item of a section that is a list was written, in order: a rule's place in
    /// the file.
    pub written: Vec<ours_json::Span>,
    /// The blocks this section gives to other entities.
    pub gives: Vec<Given>,
    /// The components a section is made of, as its module describes them; none for a block of
    /// an entity, which is one component with its other blocks.
    pub parts: Vec<Part>,
    /// The components this section makes the default of their kind: what a part that names none
    /// uses.
    pub defaults: Vec<Reference>,
}

/// A block a section gives to an entity, or to another section when `name` is empty: the
/// resolver `dns` gives an outbound.
#[derive(Clone)]
pub struct Given {
    pub section: &'static str,
    pub name: String,
    pub block: &'static str,
    pub decoded: Decoded,
}

/// What a reload keeps, rebuilds or drops on its own, as the module that owns it describes it.
#[derive(Clone, Debug)]
pub struct Part {
    pub kind: ComponentKind,
    /// Empty for the only one of its kind.
    pub name: String,
    /// What tells the component to rebuild when it changes.
    pub cold: Value,
    pub references: Vec<Reference>,
    /// Kinds of which it uses the default one, naming none.
    pub defaults: Vec<ours_codec::RefKind>,
    /// Members of other sections it reads, by section and key.
    pub reads: Vec<(&'static str, &'static str)>,
}

impl Part {
    pub fn of(
        kind: ComponentKind,
        name: impl Into<String>,
        value: &(impl Encode + References),
    ) -> Part {
        let mut references = Vec::new();
        value.references(&mut references);
        Part {
            kind,
            name: name.into(),
            cold: value.encode(),
            references,
            defaults: Vec::new(),
            reads: Vec::new(),
        }
    }
}

impl Decoded {
    /// Decodes `node` into `T` with the native configuration's exact member names.
    pub fn of<T: Default + Decode + Encode + References + Send + Sync + 'static>(
        node: &Node,
    ) -> Result<Decoded> {
        let mut cx = Cx::new();
        cx.exact_names = true;
        let value: T = ours_codec::decode_new(node, &mut cx)?;
        Ok(Decoded::new(value))
    }

    pub fn new<T: Encode + References + Send + Sync + 'static>(value: T) -> Decoded {
        let canonical = value.encode();
        let mut references = Vec::new();
        value.references(&mut references);
        Decoded {
            value: Arc::new(value),
            canonical,
            references,
            cold: None,
            written: Vec::new(),
            gives: Vec::new(),
            parts: Vec::new(),
            defaults: Vec::new(),
        }
    }
}

impl Decoded {
    /// All of the block is applied by a reload in place: it rebuilds nothing.
    pub fn hot(mut self) -> Decoded {
        self.cold = Some(Value::Null);
        self
    }

    /// The section is one component of `kind`.
    pub fn whole(mut self, kind: ComponentKind) -> Decoded {
        self.parts = vec![Part {
            kind,
            name: String::new(),
            cold: self.canonical.clone(),
            references: self.references.clone(),
            defaults: Vec::new(),
            reads: Vec::new(),
        }];
        self
    }

    /// The section is a list, each item a component of `kind` by its name.
    pub fn each<T: Encode + References + 'static>(
        mut self,
        kind: ComponentKind,
        name: fn(&T) -> &str,
    ) -> Decoded {
        if let Some(items) = self.value.downcast_ref::<Vec<T>>() {
            self.parts = items
                .iter()
                .map(|item| Part::of(kind, name(item), item))
                .collect();
        }
        self
    }
}

/// A configuration as the kernel takes it: what the modules decoded, by section and by entity.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Config {
    /// The top-level sections by key.
    pub sections: Blocks,
    pub inbounds: Vec<(String, Blocks)>,
    pub outbounds: Vec<(String, Blocks)>,
    /// Both an outbound and an inbound by one name, as sing-box's `endpoints`.
    pub endpoints: Vec<(String, Blocks)>,
    pub rule_sets: Vec<(String, Blocks)>,
}

/// Decodes the node of one variant of a block, `transport: { ws: <node> }`, or of a block without
/// variants.
pub type BlockDecoder = fn(node: &Node) -> Result<Decoded>;

/// The decoded blocks of one entity, by block name.
#[derive(Clone, Default)]
pub struct Blocks {
    entries: Vec<(String, Decoded)>,
    /// The name of the protocol block, which is the entity's type.
    kind: Option<String>,
}

impl Blocks {
    pub const fn new() -> Blocks {
        Blocks {
            entries: Vec::new(),
            kind: None,
        }
    }

    /// The blocks of an entity that has its protocol block alone.
    pub fn of(kind: &str, protocol: Decoded) -> Blocks {
        let mut blocks = Blocks::new();
        blocks.set_protocol(kind, protocol);
        blocks
    }

    pub fn set_protocol(&mut self, kind: &str, decoded: Decoded) {
        self.insert(kind, decoded);
        self.kind = Some(kind.to_string());
    }

    /// The entity's type: the key of its protocol block.
    pub fn kind(&self) -> Option<&str> {
        self.kind.as_deref()
    }

    /// The protocol block as its module decoded it.
    pub fn protocol<T: Any>(&self) -> std::result::Result<&T, String> {
        let kind = self.kind().ok_or("no protocol block")?;
        self.get(kind)
            .ok_or_else(|| format!("the `{kind}` block is not what its factory decodes"))
    }

    /// The blocks without what a reload applies in place: what tells a component to rebuild.
    pub fn cold(&self) -> Value {
        Value::Object(
            self.entries
                .iter()
                // A block all of which a reload applies in place is as good as absent.
                .filter(|(_, decoded)| !matches!(decoded.cold, Some(Value::Null)))
                .map(|(name, decoded)| Member {
                    key: name.clone(),
                    key_span: Default::default(),
                    value: Node::new(decoded.cold.as_ref().unwrap_or(&decoded.canonical).clone()),
                })
                .collect(),
        )
    }

    pub fn insert(&mut self, name: &str, decoded: Decoded) {
        self.entries.retain(|(known, _)| known != name);
        self.entries.push((name.to_string(), decoded));
    }

    pub fn get<T: Any>(&self, name: &str) -> Option<&T> {
        self.entries
            .iter()
            .find(|(known, _)| known == name)?
            .1
            .value
            .downcast_ref()
    }

    /// Block `name` as configured, without positions.
    pub fn canonical_of(&self, name: &str) -> Option<&Value> {
        self.entries
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, decoded)| &decoded.canonical)
    }

    /// Whether block `name` is there and sets something.
    pub fn sets(&self, name: &str) -> bool {
        match self.canonical_of(name) {
            None | Some(Value::Null) => false,
            Some(Value::Object(members)) => !members.is_empty(),
            Some(Value::Array(items)) => !items.is_empty(),
            Some(_) => true,
        }
    }

    /// Every block by name, in the order they were decoded.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &Decoded)> {
        self.entries
            .iter()
            .map(|(name, decoded)| (name.as_str(), decoded))
    }

    /// The tags every block names.
    pub fn references(&self) -> impl Iterator<Item = &Reference> {
        self.entries
            .iter()
            .flat_map(|(_, decoded)| &decoded.references)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The blocks as one value, for what compares configurations.
    pub fn canonical(&self) -> Value {
        Value::Object(
            self.entries
                .iter()
                .map(|(name, decoded)| Member {
                    key: name.clone(),
                    key_span: Default::default(),
                    value: Node::new(decoded.canonical.clone()),
                })
                .collect(),
        )
    }
}

impl PartialEq for Blocks {
    fn eq(&self, other: &Self) -> bool {
        self.canonical() == other.canonical()
    }
}

impl fmt::Debug for Blocks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&ours_json::to_string_pretty(&self.canonical()))
    }
}

impl References for Blocks {}

/// Describes a part of the configuration's JSON Schema.
pub type SchemaPart = fn(decoders: &Decoders) -> Value;

/// The block decoders of a build, and every variant of the workspace, for the error a variant
/// left out of it gets.
#[derive(Clone, Default)]
pub struct Decoders {
    entries: Vec<(&'static str, &'static str, BlockDecoder)>,
    /// `(section, type)` of every inbound and outbound type built in, with the blocks it takes.
    takes: Vec<(&'static str, &'static str, &'static [&'static str])>,
    /// `(block, variant, module)` of every module of the workspace.
    known: Vec<(&'static str, &'static str, &'static str)>,
    /// The variants modules add to each other's points, by point and key.
    extensions: Vec<(&'static str, &'static str, &'static (dyn Any + Sync))>,
    /// The top-level sections modules own, by key, with the component each is as a whole.
    sections: Vec<(&'static str, Option<ComponentKind>, SectionDecoder)>,
    /// The sources of rule-sets, by key.
    rule_sets: Vec<(&'static str, SectionDecoder)>,
    /// The sections modules supply entities for, by key.
    sources: Vec<(&'static str, Expand)>,
    /// What a source reads from in place of its module's own state, by section.
    held: Vec<(&'static str, Arc<dyn Any + Send + Sync>)>,
    checks: Vec<Check>,
    /// The parts of the JSON Schema modules describe, by name.
    schemas: Vec<(&'static str, SchemaPart)>,
}

impl Decoders {
    pub fn new(
        entries: Vec<(&'static str, &'static str, BlockDecoder)>,
        known: Vec<(&'static str, &'static str, &'static str)>,
    ) -> Decoders {
        Decoders {
            entries,
            known,
            ..Default::default()
        }
    }

    /// Says which blocks each built-in type of `section` takes; a type not listed is not checked.
    pub fn with_takes(
        mut self,
        takes: Vec<(&'static str, &'static str, &'static [&'static str])>,
    ) -> Decoders {
        self.takes = takes;
        self
    }

    pub fn with_extensions(
        mut self,
        extensions: Vec<(&'static str, &'static str, &'static (dyn Any + Sync))>,
    ) -> Decoders {
        self.extensions = extensions;
        self
    }

    /// Variant `key` of `point`, as the module that adds it gave it.
    pub fn extension(&self, point: &str, key: &str) -> Option<&'static (dyn Any + Sync)> {
        self.extensions
            .iter()
            .find(|(p, k, _)| *p == point && *k == key)
            .map(|(_, _, value)| *value)
    }

    /// The keys `point` has in this build.
    pub fn extensions<'a>(
        &'a self,
        point: &'a str,
    ) -> impl Iterator<Item = (&'static str, &'static (dyn Any + Sync))> + 'a {
        self.extensions
            .iter()
            .filter(move |(p, _, _)| *p == point)
            .map(|(_, key, value)| (*key, *value))
    }

    /// The module that provides `key` at `point` and is left out of this build.
    pub fn left_out(&self, point: &str, key: &str) -> Option<&'static str> {
        self.known
            .iter()
            .find(|(p, k, _)| *p == point && *k == key)
            .map(|(_, _, module)| *module)
    }

    pub fn with_sections(
        mut self,
        sections: Vec<(&'static str, Option<ComponentKind>, SectionDecoder)>,
    ) -> Decoders {
        self.sections.extend(sections);
        self
    }

    /// Adds the decoder of one section.
    pub fn and_section(
        mut self,
        key: &'static str,
        kind: Option<ComponentKind>,
        decode: SectionDecoder,
    ) -> Decoders {
        self.sections.push((key, kind, decode));
        self
    }

    /// Adds the decoder of one block, or of one of its variants.
    pub fn and_block(
        mut self,
        block: &'static str,
        key: &'static str,
        decode: BlockDecoder,
    ) -> Decoders {
        self.entries.push((block, key, decode));
        self
    }

    pub fn with_sources(mut self, sources: Vec<(&'static str, Expand)>) -> Decoders {
        self.sources = sources;
        self
    }

    pub fn with_checks(mut self, checks: Vec<Check>) -> Decoders {
        self.checks = checks;
        self
    }

    pub fn with_schemas(mut self, schemas: Vec<(&'static str, SchemaPart)>) -> Decoders {
        self.schemas = schemas;
        self
    }

    /// Names of the schema parts, without evaluating them.
    pub fn schema_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.schemas.iter().map(|(name, _)| *name)
    }

    /// The parts of the JSON Schema modules describe, by name.
    pub fn schemas(&self) -> impl Iterator<Item = (&'static str, Value)> + '_ {
        self.schemas
            .iter()
            .map(|(name, schema)| (*name, schema(self)))
    }

    /// Runs every module's check of the loaded configuration; the first finding stops it.
    pub fn check(&self, view: &dyn View) -> std::result::Result<(), Located> {
        self.checks.iter().try_for_each(|check| check(view))
    }

    /// Has the source of `section` read from `held` rather than from its module's state.
    pub fn with_held(
        mut self,
        section: &'static str,
        held: Arc<dyn Any + Send + Sync>,
    ) -> Decoders {
        self.held.retain(|(k, _)| *k != section);
        self.held.push((section, held));
        self
    }

    /// The entities the module of section `key` supplies for it; none without such a module.
    pub fn expand(&self, key: &str, node: &Node, scope: &dyn Scope) -> Result<Expanded> {
        match self.sources.iter().find(|(k, _)| *k == key) {
            Some((_, expand)) => expand(
                node,
                scope,
                self.held
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, held)| held.as_ref()),
            ),
            None => Ok(Expanded::default()),
        }
    }

    pub fn with_rule_sets(mut self, rule_sets: Vec<(&'static str, SectionDecoder)>) -> Decoders {
        self.rule_sets = rule_sets;
        self
    }

    /// Decodes a rule-set kept at source `key` (`remote`, `file`, `inline`).
    pub fn decode_rule_set(
        &self,
        key: &str,
        node: &Node,
        scope: &dyn Scope,
        offset: usize,
    ) -> Result<Decoded> {
        match self.rule_sets.iter().find(|(k, _)| *k == key) {
            Some((_, decode)) => decode(node, scope),
            None => {
                let message = match self
                    .known
                    .iter()
                    .find(|(p, k, _)| *p == "rule_sets" && *k == key)
                {
                    Some((_, _, module)) => {
                        format!("rule-set source `{key}` is not built in (feature `{module}`)")
                    }
                    None => format!("unknown rule-set source `{key}`"),
                };
                Err(Error {
                    path: String::new(),
                    offset: Some(offset),
                    message,
                })
            }
        }
    }

    /// Whether a module of this build owns the section `key`.
    pub fn has_section(&self, key: &str) -> bool {
        self.sections.iter().any(|(k, _, _)| *k == key)
    }

    /// Whether `key` is a section of a module of the workspace, built in or not.
    pub fn knows_section(&self, key: &str) -> bool {
        self.has_section(key)
            || self
                .known
                .iter()
                .any(|(point, known, _)| *point == "sections" && *known == key)
    }

    /// Decodes the top-level section `key` by the module that owns it.
    pub fn decode_section(
        &self,
        key: &str,
        node: &Node,
        scope: &dyn Scope,
        offset: usize,
    ) -> Result<Decoded> {
        match self.sections.iter().find(|(k, _, _)| *k == key) {
            Some((_, kind, decode)) => {
                let decoded = decode(node, scope)?;
                Ok(match kind {
                    Some(kind) => decoded.whole(*kind),
                    None => decoded,
                })
            }
            None => {
                let message = match self
                    .known
                    .iter()
                    .find(|(p, k, _)| *p == "sections" && *k == key)
                {
                    Some((_, _, module)) => format!("`{key}` is not built in (feature `{module}`)"),
                    None => format!("unknown `{key}`"),
                };
                Err(Error {
                    path: String::new(),
                    offset: Some(offset),
                    message,
                })
            }
        }
    }

    /// Whether a `kind` of `section` takes `block`; true when this build does not know the type,
    /// which fails as unknown on its own.
    pub fn takes(&self, section: &str, kind: &str, block: &str) -> bool {
        match self
            .takes
            .iter()
            .find(|(s, k, _)| *s == section && *k == kind)
        {
            Some((_, _, blocks)) => blocks.contains(&block),
            None => true,
        }
    }

    /// Decodes variant `key` of `block` from `node`; `offset` is where the variant was written.
    pub fn decode(&self, block: &str, key: &str, node: &Node, offset: usize) -> Result<Decoded> {
        self.find(block, key, node, offset, &format!("{block} `{key}`"))
    }

    /// Decodes the protocol block `kind` of an entity of `section` (`inbounds` or `outbounds`).
    pub fn decode_protocol(
        &self,
        section: &str,
        kind: &str,
        node: &Node,
        offset: usize,
    ) -> Result<Decoded> {
        self.find(
            section,
            kind,
            node,
            offset,
            &format!("{} type `{kind}`", section.trim_end_matches('s')),
        )
    }

    /// Decodes `block`, which has no variants, as `side` (`inbound` or `outbound`) takes it.
    pub fn decode_side(
        &self,
        block: &str,
        side: &str,
        node: &Node,
        offset: usize,
    ) -> Result<Decoded> {
        self.find(block, side, node, offset, &format!("`{block}`"))
    }

    fn find(
        &self,
        block: &str,
        key: &str,
        node: &Node,
        offset: usize,
        name: &str,
    ) -> Result<Decoded> {
        match self
            .entries
            .iter()
            .find(|(b, k, _)| *b == block && *k == key)
        {
            Some((_, _, decode)) => decode(node),
            None => {
                let available: Vec<&str> = self
                    .entries
                    .iter()
                    .filter(|(b, k, _)| {
                        *b == block && !(block == "outbounds" && matches!(*k, "group" | "block"))
                    })
                    .map(|(_, k, _)| *k)
                    .collect();
                let available = if available.is_empty() {
                    "(none)".to_string()
                } else {
                    available.join(", ")
                };
                let message = match self.known.iter().find(|(b, k, _)| *b == block && *k == key) {
                    Some((_, _, module)) => format!(
                        "{name} is not built in (feature `{module}`); available: {available}"
                    ),
                    None => format!("unknown {name}; available: {available}"),
                };
                Err(Error {
                    path: String::new(),
                    offset: Some(offset),
                    message,
                })
            }
        }
    }
}

/// What reading a rule, a rule-set or a group needs to know about the rest of the configuration.
pub trait Scope {
    /// `outbound` or `group`, for a name the configuration defines.
    fn kind(&self, name: &str) -> Option<&'static str>;
    /// A reference that names its kind, as `outbound: direct` or `group: main`.
    fn of_kind(&self, node: &Node, kind: &str) -> Result<String>;
    /// A reference to an outbound or a group.
    fn any(&self, node: &Node, what: &str) -> Result<String>;
    /// The names a pattern selects, in definition order, with the warning of a pattern that
    /// selects only what may be absent now.
    fn select(&self, pattern: &str, span: ours_json::Span)
    -> Result<(Vec<String>, Option<String>)>;
    fn has_rule_set(&self, name: &str) -> bool;
    fn warn(&self, warning: String);
    /// Variant `key` of `point`, of the type the module that opens the point defines: how one
    /// module uses what another adds without naming it.
    fn extension(&self, point: &str, key: &str) -> Option<&'static (dyn Any + Sync)>;
    /// The module that provides `key` at `point` when this build is without it.
    fn left_out(&self, _point: &str, _key: &str) -> Option<&'static str> {
        None
    }
    /// Declares a namespace of names that come and go, which only groups reach: a subscription's.
    fn namespace(&self, name: &str);
    /// A name of `section` no entity has yet, `base` or `base-<n>`, taken from now on.
    fn unique(&self, section: &str, base: &str) -> String;
    /// Whether `entity` would load as it is, with the reason if not: for a source that leaves
    /// out what does not.
    fn accepts(&self, entity: &Entity) -> std::result::Result<(), String>;
}

/// An inbound, an outbound or a leading route rule a module supplies beside the written ones,
/// in the native configuration's own shape: it is read the way a written one is.
pub struct Entity {
    /// `inbounds`, `outbounds` or `route.rules`.
    pub section: &'static str,
    pub name: String,
    pub node: Node,
    /// The namespace of names that come and go, which the entity belongs to: a subscription's.
    pub namespace: Option<String>,
}

/// What a module supplies for a section.
#[derive(Default)]
pub struct Expanded {
    pub entities: Vec<Entity>,
}

/// Gives the entities a section stands for now.
/// `held` is what the caller reads the entities from in place of the module's own state: a
/// draft's or a test's.
pub type Expand =
    fn(node: &Node, scope: &dyn Scope, held: Option<&(dyn Any + Send + Sync)>) -> Result<Expanded>;

/// An inbound or an outbound as a check sees it: its name and what modules decoded of it.
pub struct Seen<'a> {
    /// `inbounds` or `outbounds`.
    pub section: &'a str,
    pub name: &'a str,
    pub blocks: &'a Blocks,
    /// The section whose module supplied it, for one that was not written: `dns` for a listener.
    pub supplied: Option<&'a str>,
}

/// The loaded configuration as a check that spans entities sees it: other modules' entities only
/// through what was decoded of them, and where they were written.
pub trait View {
    fn entities(&self) -> Vec<Seen<'_>>;
    /// Where the member at `path` under the entity was written: its key and its value.
    fn written(
        &self,
        section: &str,
        name: &str,
        path: &[&str],
    ) -> Option<(ours_json::Span, ours_json::Span)>;
}

/// What a check found, with where; `first` is the earlier of two things that cannot both be.
pub struct Located {
    pub message: String,
    pub span: Option<ours_json::Span>,
    pub first: Option<ours_json::Span>,
}

/// A check of what a module asks of the rest of the configuration, run once everything is decoded.
pub type Check = fn(view: &dyn View) -> std::result::Result<(), Located>;

/// Decodes a top-level section the module owns into the module's value.
pub type SectionDecoder = fn(node: &Node, scope: &dyn Scope) -> Result<Decoded>;
