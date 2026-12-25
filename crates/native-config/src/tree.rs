//! Reading the YAML tree and building the lowered one, with spans carried over.

use std::collections::HashMap;

use ours_json::{Member, Node, Span, Value};

use crate::{Error, Result};

/// The members of a mapping, taken out one by one; what is left is unknown.
#[derive(Clone)]
pub struct Map {
    pub span: Span,
    members: Vec<Member>,
}

impl Map {
    /// A mapping; `null` (a key without a value) is an empty one.
    pub fn new(node: Node, what: &str) -> Result<Map> {
        match node.value {
            Value::Object(members) => Ok(Map {
                span: node.span,
                members,
            }),
            Value::Null => Ok(Map {
                span: node.span,
                members: Vec::new(),
            }),
            other => Err(Error::at_span(
                node.span,
                format!(
                    "{what}: expected a mapping, not {}",
                    ours_config::kind_of(&other)
                ),
            )),
        }
    }

    pub fn entries(&self) -> &[Member] {
        &self.members
    }

    pub fn contains(&self, key: &str) -> bool {
        self.members.iter().any(|member| member.key == key)
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.members.iter().map(|member| member.key.as_str())
    }

    pub fn take(&mut self, key: &str) -> Option<Member> {
        let index = self.members.iter().position(|member| member.key == key)?;
        Some(self.members.remove(index))
    }

    pub fn take_value(&mut self, key: &str) -> Option<Node> {
        self.take(key).map(|member| member.value)
    }

    /// Every member, in order, leaving the map empty.
    pub fn drain(&mut self) -> Vec<Member> {
        std::mem::take(&mut self.members)
    }

    pub fn push(&mut self, member: Member) {
        self.members.push(member);
    }

    /// An error at the first member left, naming what `what` allows.
    /// Refuses a key not in `allowed` before any member is read, so the error points at the key
    /// and not at whatever a misspelled section would have made fail first.
    pub fn known(&self, what: &str, allowed: &[&str]) -> Result<()> {
        match self
            .members
            .iter()
            .find(|member| !allowed.contains(&member.key.as_str()))
        {
            None => Ok(()),
            Some(member) => Err(Error::at_span(
                member.key_span,
                ours_codec::suggest::unknown_field(what, &member.key, allowed),
            )),
        }
    }

    pub fn finish(self, what: &str, allowed: &[&str]) -> Result<()> {
        match self.members.first() {
            None => Ok(()),
            Some(member) => Err(Error::at_span(
                member.key_span,
                ours_codec::suggest::unknown_field(what, &member.key, allowed),
            )),
        }
    }

    pub fn into_node(self) -> Node {
        Node {
            value: Value::Object(self.members),
            span: self.span,
        }
    }
}

pub fn string(node: &Node, what: &str) -> Result<String> {
    match &node.value {
        Value::String(text) => Ok(text.clone()),
        other => Err(Error::at_span(
            node.span,
            format!(
                "{what}: expected a string, not {}",
                ours_config::kind_of(other)
            ),
        )),
    }
}

pub fn list(node: Node, what: &str) -> Result<Vec<Node>> {
    match node.value {
        Value::Array(items) => Ok(items),
        other => Err(Error::at_span(
            node.span,
            format!(
                "{what}: expected a list, not {}",
                ours_config::kind_of(&other)
            ),
        )),
    }
}

pub fn member(key: &str, value: Node) -> Member {
    Member {
        key: key.to_string(),
        key_span: value.span,
        value,
    }
}

pub fn text(value: &str, span: Span) -> Node {
    Node {
        value: Value::String(value.to_string()),
        span,
    }
}

pub fn object(members: Vec<Member>, span: Span) -> Node {
    Node {
        value: Value::Object(members),
        span,
    }
}

pub fn array(items: Vec<Node>, span: Span) -> Node {
    Node {
        value: Value::Array(items),
        span,
    }
}

/// The one key of a block chosen by its key, as `transport: { ws: ... }`.
pub fn single(node: Node, what: &str) -> Result<(Member, Span)> {
    let span = node.span;
    let mut map = Map::new(node, what)?;
    let mut members = map.drain();
    match members.len() {
        1 => Ok((members.remove(0), span)),
        0 => Err(Error::at_span(span, format!("{what}: expected one key"))),
        _ => Err(Error::at_span(
            members[1].key_span,
            format!(
                "{what}: expected one key, found `{}` and `{}`",
                members[0].key, members[1].key
            ),
        )),
    }
}

/// A step of a path into the YAML document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Segment {
    Key(String),
    Index(usize),
}

impl Segment {
    pub fn key(key: &str) -> Segment {
        Segment::Key(key.to_string())
    }
}

/// Where in the YAML document an object of the loaded configuration was written: `count`
/// sibling items from `path` on (a `do: options` with its `to` is two).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    /// The object as the dashboard names it: `outbound[proxy]`, `route.rules[3]`, …
    pub id: String,
    pub path: Vec<Segment>,
    pub count: usize,
}

/// The shared namespace of outbounds and groups.
#[derive(Default)]
pub struct Names {
    /// Every name in definition order: outbounds, groups, then the servers of subscriptions.
    pub order: Vec<String>,
    kinds: HashMap<String, (Kind, Span)>,
    /// The servers of subscriptions, with the subscription of each.
    servers: HashMap<String, String>,
    subscriptions: std::cell::RefCell<Vec<String>>,
    gone: std::cell::RefCell<Vec<(String, Span)>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Outbound,
    Group,
}

impl Kind {
    fn with_article(self) -> &'static str {
        match self {
            Kind::Outbound => "an outbound",
            Kind::Group => "a group",
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Kind::Outbound => "outbound",
            Kind::Group => "group",
        }
    }
}

pub const PATTERN_CHARS: &[char] = &['*', '?', '[', ']', '{', '}'];

/// Separates a subscription's name from its server's: `work/de-1`.
pub const SUBSCRIPTION_SEPARATOR: char = '/';

/// Checks a name written in the configuration: the pattern characters, and `/`, which only the
/// servers of subscriptions have, are reserved.
pub fn check_name(name: &str, span: Span) -> Result<()> {
    if name.contains(PATTERN_CHARS) {
        return Err(Error::at_span(
            span,
            format!("`{name}`: the characters * ? [ ] {{ }} are reserved for patterns"),
        ));
    }
    if name.contains(SUBSCRIPTION_SEPARATOR) {
        return Err(Error::at_span(
            span,
            format!("`{name}`: `/` is reserved for the servers of subscriptions"),
        ));
    }
    if name.is_empty() {
        return Err(Error::at_span(span, "an empty name"));
    }
    Ok(())
}

impl Names {
    pub fn add(&mut self, name: &str, span: Span, kind: Kind) -> Result<()> {
        check_name(name, span)?;
        self.insert(name, span, kind)
    }

    /// The name of a subscription, whose servers come later.
    pub fn add_subscription(&self, name: &str) {
        if !self
            .subscriptions
            .borrow()
            .iter()
            .any(|known| known == name)
        {
            self.subscriptions.borrow_mut().push(name.to_string());
        }
    }

    /// A server of a subscription; its name is `<subscription>/<server>` and unique already.
    pub fn add_server(&mut self, name: &str, subscription: &str, span: Span) -> Result<()> {
        self.servers
            .insert(name.to_string(), subscription.to_string());
        self.insert(name, span, Kind::Outbound)
    }

    /// The groups of subscriptions that were named and are not there now, with where.
    pub fn gone(&self) -> Vec<(String, Span)> {
        self.gone.borrow().clone()
    }

    /// A name in a subscription's namespace that is no server: a group the subscription
    /// describes.
    pub fn add_supplied(&mut self, name: &str, span: Span, kind: Kind) -> Result<()> {
        self.insert(name, span, kind)
    }

    /// The subscription whose server this is.
    pub fn subscription_of(&self, name: &str) -> Option<&str> {
        self.servers.get(name).map(String::as_str)
    }

    /// Whether `name` is in a subscription's namespace, imported now or not.
    pub fn in_subscription(&self, name: &str) -> bool {
        name.split_once(SUBSCRIPTION_SEPARATOR)
            .is_some_and(|(subscription, _)| {
                self.subscriptions
                    .borrow()
                    .iter()
                    .any(|known| known == subscription)
            })
    }

    fn insert(&mut self, name: &str, span: Span, kind: Kind) -> Result<()> {
        if let Some((other, first)) = self.kinds.get(name) {
            return Err(Error::at_span(
                span,
                format!("`{name}` is already the name of {}", other.with_article()),
            )
            .first_at(*first));
        }
        self.kinds.insert(name.to_string(), (kind, span));
        self.order.push(name.to_string());
        Ok(())
    }

    /// The closest name of `kind`, or of either kind, to a misspelt one.
    fn hint(&self, name: &str, kind: Option<Kind>) -> String {
        if name == "defaults" {
            return ": `defaults` in `outbounds` is not an outbound but the blocks every outbound shares"
                .to_string();
        }
        let names = self
            .order
            .iter()
            .filter(|known| kind.is_none() || self.kind(known) == kind)
            .map(String::as_str);
        ours_codec::suggest::did_you_mean(name, names)
    }

    pub fn kind(&self, name: &str) -> Option<Kind> {
        self.kinds.get(name).map(|(kind, _)| *kind)
    }

    /// A reference to an outbound or a group. A subscription's servers come and go, so only a
    /// group reaches them.
    pub fn any(&self, node: &Node, what: &str) -> Result<String> {
        let name = string(node, what)?;
        if self.kind(&name) != Some(Kind::Group) {
            self.not_server(&name, node.span, what)?;
        }
        match self.kind(&name) {
            Some(_) => Ok(name),
            None => Err(Error::at_span(
                node.span,
                format!(
                    "{what}: no outbound or group `{name}`{}",
                    self.hint(&name, None)
                ),
            )),
        }
    }

    fn not_server(&self, name: &str, span: Span, what: &str) -> Result<()> {
        if self.subscription_of(name).is_some() || self.in_subscription(name) {
            return Err(Error::at_span(
                span,
                format!("{what}: `{name}` is a server of a subscription: reach it through a group"),
            ));
        }
        Ok(())
    }

    /// A reference that names its kind, as `outbound: direct` or `group: main`.
    pub fn of_kind(&self, node: &Node, kind: Kind) -> Result<String> {
        let name = string(node, kind.word())?;
        // A group a subscription describes may be named, and may be gone the next time the
        // subscription is read: the name then stands for where everything else goes.
        if kind == Kind::Group
            && self.in_subscription(&name)
            && self.kind(&name) != Some(Kind::Outbound)
        {
            if self.kind(&name).is_none()
                && !self.gone.borrow().iter().any(|(known, _)| *known == name)
            {
                self.gone.borrow_mut().push((name.clone(), node.span));
            }
            return Ok(name);
        }
        self.not_server(&name, node.span, kind.word())?;
        match self.kind(&name) {
            Some(found) if found == kind => Ok(name),
            Some(found) => Err(Error::at_span(
                node.span,
                format!(
                    "`{name}` is {}: use `{}: {name}`",
                    found.with_article(),
                    found.word()
                ),
            )),
            None => Err(Error::at_span(
                node.span,
                format!(
                    "no {} `{name}`{}",
                    kind.word(),
                    self.hint(&name, Some(kind))
                ),
            )),
        }
    }

    /// The names a pattern selects, in definition order; a plain name selects itself.
    pub fn select(&self, pattern: &str, span: Span) -> Result<Vec<String>> {
        if !pattern.contains(PATTERN_CHARS) {
            return match self.kind(pattern) {
                Some(_) => Ok(vec![pattern.to_string()]),
                None => Err(Error::at_span(
                    span,
                    format!(
                        "no outbound or group `{pattern}`{}",
                        self.hint(pattern, None)
                    ),
                )),
            };
        }
        let mut alternatives = expand_braces(pattern);
        // The names of servers have lost the marks a pattern copied from one may still have.
        alternatives.extend(expand_braces(&ours_config::plain_name(pattern)));
        let selected: Vec<String> = self
            .order
            .iter()
            .filter(|name| alternatives.iter().any(|glob| glob_match(glob, name)))
            .cloned()
            .collect();
        if selected.is_empty() {
            return Err(Error::at_span(
                span,
                format!("`{pattern}` matches no outbound or group"),
            ));
        }
        Ok(selected)
    }

    /// The same for a reference that may reach into subscriptions, whose servers change while
    /// running: a name or a pattern of their namespace that selects nothing selects nothing,
    /// and says so in the warning.
    pub fn select_soft(&self, pattern: &str, span: Span) -> Result<(Vec<String>, Option<String>)> {
        let soft = if pattern.contains(PATTERN_CHARS) {
            pattern.contains(SUBSCRIPTION_SEPARATOR)
        } else {
            self.in_subscription(pattern)
        };
        match self.select(pattern, span) {
            Err(_) if soft && pattern.contains(PATTERN_CHARS) => Ok((
                Vec::new(),
                Some(format!("`{pattern}` matches no server now")),
            )),
            Err(_) if soft => Ok((Vec::new(), Some(format!("`{pattern}` is not a server now")))),
            other => Ok((other?, None)),
        }
    }
}

/// `a{b,c}d` as `abd` and `acd`; braces do not nest.
fn expand_braces(pattern: &str) -> Vec<String> {
    let Some(open) = pattern.find('{') else {
        return vec![pattern.to_string()];
    };
    let Some(length) = pattern[open..].find('}') else {
        return vec![pattern.to_string()];
    };
    let close = open + length;
    let (head, tail) = (&pattern[..open], &pattern[close + 1..]);
    pattern[open + 1..close]
        .split(',')
        .flat_map(|choice| expand_braces(&format!("{head}{choice}{tail}")))
        .collect()
}

/// `*`, `?` and `[...]` (with `!` or `^` to negate and `a-z` ranges).
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    matches_from(&pattern, &name)
}

fn matches_from(pattern: &[char], name: &[char]) -> bool {
    match pattern.first() {
        None => name.is_empty(),
        Some('*') => (0..=name.len()).any(|skip| matches_from(&pattern[1..], &name[skip..])),
        Some('?') => !name.is_empty() && matches_from(&pattern[1..], &name[1..]),
        Some('[') => {
            let Some(close) = pattern
                .iter()
                .skip(1)
                .position(|&c| c == ']')
                .map(|index| index + 1)
            else {
                return name.first() == Some(&'[') && matches_from(&pattern[1..], &name[1..]);
            };
            let Some(&c) = name.first() else { return false };
            let mut class = &pattern[1..close];
            let negate = matches!(class.first(), Some('!' | '^'));
            if negate {
                class = &class[1..];
            }
            let mut found = false;
            let mut index = 0;
            while index < class.len() {
                if index + 2 < class.len() && class[index + 1] == '-' {
                    found |= class[index] <= c && c <= class[index + 2];
                    index += 3;
                } else {
                    found |= class[index] == c;
                    index += 1;
                }
            }
            found != negate && matches_from(&pattern[close + 1..], &name[1..])
        }
        Some(&c) => name.first() == Some(&c) && matches_from(&pattern[1..], &name[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob_match("wg-*", "wg-home"));
        assert!(!glob_match("wg-*", "proxy-wg"));
        assert!(glob_match("proxy-?e", "proxy-de"));
        assert!(glob_match("proxy-[a-d]e", "proxy-de"));
        assert!(!glob_match("proxy-[!d]e", "proxy-de"));
        assert_eq!(
            expand_braces("proxy-{de,nl}-*"),
            vec!["proxy-de-*", "proxy-nl-*"]
        );
    }
}
