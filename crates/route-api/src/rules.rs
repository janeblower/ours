//! How a rule keeps the conditions of modules written in it, and the scope they are read in
//! outside a configuration.

use std::any::Any;
use std::fmt;
use std::sync::Arc;

use ours_api::config::{Entity, Scope};
use ours_api::rules::{Condition, Entry, Group, Place};
use ours_codec::{Cx, Decode, Encode, Error, References, Result};
use ours_json::{Member, Node, Span, Value};

/// The condition `key` a module of this build adds.
pub fn entry(scope: &dyn Scope, key: &str) -> Option<&'static Entry> {
    scope
        .extension("conditions", key)
        .and_then(|value| (value as &dyn Any).downcast_ref())
}

/// One condition of a module as a rule has it: the value it was written with, which is what
/// two rules are compared and written back by, and what its module made of it.
#[derive(Clone)]
pub struct Extension {
    pub key: String,
    pub value: Node,
    read: Option<Grouped>,
}

/// A compiled condition with the group it belongs to.
pub type Grouped = (Group, Arc<dyn Condition>);

/// The conditions of modules in a rule, in the order written.
#[derive(Clone, Default)]
pub struct Written(Vec<Extension>);

impl Written {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Adds a condition its module has read.
    pub fn push(&mut self, key: String, value: Node, group: Group, condition: Arc<dyn Condition>) {
        self.0.push(Extension {
            key,
            value,
            read: Some((group, condition)),
        });
    }

    /// Has each condition read by its module. A rule decodes without knowing the modules, so
    /// whoever decodes rules calls this before they are compiled.
    pub fn resolve(&mut self, scope: &dyn Scope, place: Place) -> Result<()> {
        for extension in &mut self.0 {
            let entry = entry(scope, &extension.key)
                .filter(|entry| entry.applies.contains(&place))
                .ok_or_else(|| Error::new(format!("unknown condition `{}`", extension.key)))?;
            extension.read = Some((entry.group, (entry.decode)(&extension.value, scope)?));
        }
        Ok(())
    }

    /// The compiled conditions with their groups.
    pub fn conditions(&self) -> std::result::Result<Vec<Grouped>, String> {
        self.0
            .iter()
            .map(|extension| {
                extension.read.clone().ok_or_else(|| {
                    format!(
                        "{}: the condition was not read by its module",
                        extension.key
                    )
                })
            })
            .collect()
    }
}

impl fmt::Debug for Written {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(
                self.0
                    .iter()
                    .map(|extension| (&extension.key, &extension.value.value)),
            )
            .finish()
    }
}

impl PartialEq for Written {
    fn eq(&self, other: &Written) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .zip(&other.0)
                .all(|(a, b)| a.key == b.key && ours_config::same(&a.value, &b.value))
    }
}

impl Decode for Written {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match &node.value {
            Value::Null => Ok(()),
            Value::Object(members) => {
                self.0.extend(members.iter().map(|member| Extension {
                    key: member.key.clone(),
                    value: member.value.clone(),
                    read: None,
                }));
                Ok(())
            }
            _ => Err(cx.type_error(node, "object")),
        }
    }
}

fn without_positions(node: &Node) -> Node {
    let value = match &node.value {
        Value::Array(items) => Value::Array(items.iter().map(without_positions).collect()),
        Value::Object(members) => Value::Object(
            members
                .iter()
                .map(|member| Member::new(member.key.clone(), without_positions(&member.value)))
                .collect(),
        ),
        other => other.clone(),
    };
    Node::new(value)
}

impl Encode for Written {
    fn encode(&self) -> Value {
        Value::Object(
            self.0
                .iter()
                .map(|extension| {
                    Member::new(extension.key.clone(), without_positions(&extension.value))
                })
                .collect(),
        )
    }

    fn is_empty_value(&self) -> bool {
        self.0.is_empty()
    }
}

impl References for Written {}

/// A rule as it is shown: the conditions of modules beside its own, as they are written.
pub fn flat(rule: Value) -> Value {
    let Value::Object(mut members) = rule else {
        return rule;
    };
    if let Some(index) = members.iter().position(|member| member.key == "extensions")
        && let Value::Object(extensions) = members.remove(index).value.value
    {
        members.extend(extensions);
    }
    Value::Object(members)
}

/// The scope of what is read outside a configuration — a rule-set's rules, a test's: it knows
/// the conditions of `modules` and nothing else.
pub struct Detached(pub &'static [&'static ours_api::Module]);

impl Scope for Detached {
    fn kind(&self, _: &str) -> Option<&'static str> {
        None
    }

    fn of_kind(&self, node: &Node, kind: &str) -> Result<String> {
        Err(ours_config::error(
            node.span,
            format!("no {kind} is known here"),
        ))
    }

    fn any(&self, node: &Node, what: &str) -> Result<String> {
        Err(ours_config::error(
            node.span,
            format!("no {what} is known here"),
        ))
    }

    fn select(&self, _: &str, _: Span) -> Result<(Vec<String>, Option<String>)> {
        Ok((Vec::new(), None))
    }

    fn has_rule_set(&self, _: &str) -> bool {
        false
    }

    fn warn(&self, _: String) {}

    fn extension(&self, point: &str, key: &str) -> Option<&'static (dyn Any + Sync)> {
        self.0
            .iter()
            .flat_map(|module| module.provides)
            .find_map(|provide| {
                provide
                    .extension()
                    .filter(|(p, k, _)| *p == point && *k == key)
                    .map(|(_, _, value)| value)
            })
    }

    fn namespace(&self, _: &str) {}

    fn unique(&self, _: &str, base: &str) -> String {
        base.to_string()
    }

    fn accepts(&self, _: &Entity) -> std::result::Result<(), String> {
        Err("no configuration is known here".to_string())
    }
}
