//! Parsing the configuration: the values of its nodes, the blocks entities share and the names
//! they lower to, the schema helpers modules describe their blocks with, and the defaults more
//! than one crate reads.

use ours_codec::{Error, Result};
use ours_json::{Member, Node, Value};

mod blocks;
pub mod defaults;
pub mod dial;
mod lowering;
pub mod options;
pub mod schema;

pub use blocks::*;
pub use lowering::*;

pub fn error(span: ours_json::Span, message: impl Into<String>) -> Error {
    Error {
        path: String::new(),
        offset: Some(span.start),
        message: message.into(),
    }
}

/// What a value is, for "expected …, not …".
pub fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "an empty value",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "a list",
        Value::Object(_) => "a mapping",
    }
}

/// The members of a mapping; one written without a value has none.
pub fn members(node: &Node, what: &str) -> Result<Vec<Member>> {
    match &node.value {
        Value::Object(members) => Ok(members.clone()),
        Value::Null => Ok(Vec::new()),
        other => Err(error(
            node.span,
            format!("{what}: expected a mapping, not {}", kind_of(other)),
        )),
    }
}

pub fn take(members: &mut Vec<Member>, key: &str) -> Option<Member> {
    let index = members.iter().position(|member| member.key == key)?;
    Some(members.remove(index))
}

/// An error at the first member left, naming what `what` allows.
pub fn finish(members: &[Member], what: &str, allowed: &[&str]) -> Result<()> {
    match members.first() {
        None => Ok(()),
        Some(member) => Err(error(
            member.key_span,
            ours_codec::suggest::unknown_field(what, &member.key, allowed),
        )),
    }
}

pub fn string(node: &Node, what: &str) -> Result<String> {
    match &node.value {
        Value::String(text) => Ok(text.clone()),
        other => Err(error(
            node.span,
            format!("{what}: expected a string, not {}", kind_of(other)),
        )),
    }
}

/// A string or a list of strings, with the span of each.
pub fn strings(node: &Node, what: &str) -> Result<Vec<(String, ours_json::Span)>> {
    match &node.value {
        Value::Array(items) => items
            .iter()
            .map(|item| Ok((string(item, what)?, item.span)))
            .collect(),
        _ => Ok(vec![(string(node, what)?, node.span)]),
    }
}

pub fn list(node: &Node, what: &str) -> Result<Vec<Node>> {
    match &node.value {
        Value::Array(items) => Ok(items.clone()),
        other => Err(error(
            node.span,
            format!("{what}: expected a list, not {}", kind_of(other)),
        )),
    }
}

/// The one key of a mapping chosen by its key, as `transport: { ws: ... }`.
pub fn single(node: &Node, what: &str) -> Result<Member> {
    let mut members = members(node, what)?;
    match members.len() {
        1 => Ok(members.remove(0)),
        0 => Err(error(node.span, format!("{what}: expected one key"))),
        _ => Err(error(
            members[1].key_span,
            format!(
                "{what}: expected one key, found `{}` and `{}`",
                members[0].key, members[1].key
            ),
        )),
    }
}

/// A list of tagged objects from a map by name: how the native configuration names what the
/// option types keep in lists.
pub fn tagged(node: &Node, what: &str) -> Result<Node> {
    let mut items = Vec::new();
    for entry in members(node, what)? {
        let mut fields = members(&entry.value, &entry.key)?;
        if let Some(member) = take(&mut fields, "tag") {
            return Err(error(
                member.key_span,
                format!("{what}: the name is the key, no `tag`"),
            ));
        }
        fields.insert(
            0,
            Member {
                key: "tag".to_string(),
                key_span: entry.key_span,
                value: Node {
                    value: Value::String(entry.key.clone()),
                    span: entry.key_span,
                },
            },
        );
        items.push(Node {
            value: Value::Object(fields),
            span: entry.key_span,
        });
    }
    Ok(Node {
        value: Value::Array(items),
        span: node.span,
    })
}

/// `do: options` followed by a `to` with the same `match`: one rule. Gives the options and the
/// rule they belong to.
pub fn fuse_options(first: &Node, second: &Node) -> Option<(Node, Node)> {
    let (Value::Object(first_members), Value::Object(second_members)) =
        (&first.value, &second.value)
    else {
        return None;
    };
    let field = |members: &[Member], key: &str| {
        members
            .iter()
            .find(|member| member.key == key)
            .map(|member| member.value.clone())
    };
    let options = match field(first_members, "do")?.value {
        Value::Object(members) if members.len() == 1 && members[0].key == "options" => {
            members[0].value.clone()
        }
        _ => return None,
    };
    field(second_members, "to")?;
    if first_members
        .iter()
        .any(|member| !matches!(member.key.as_str(), "match" | "do"))
    {
        return None;
    }
    let same_match = match (
        field(first_members, "match"),
        field(second_members, "match"),
    ) {
        (None, None) => true,
        (Some(a), Some(b)) => same(&a, &b),
        _ => false,
    };
    same_match.then(|| (options, second.clone()))
}

/// Equal values, positions aside.
pub fn same(a: &Node, b: &Node) -> bool {
    match (&a.value, &b.value) {
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|(a, b)| a.key == b.key && same(&a.value, &b.value))
        }
        (a, b) => a == b,
    }
}

/// `host:port`, `[v6]:port`, `:port` or a host alone.
pub fn address(node: &Node, what: &str) -> Result<(String, Option<u16>)> {
    let Value::String(text) = &node.value else {
        return Err(error(node.span, format!("{what}: expected a string")));
    };
    let invalid = || error(node.span, format!("{what}: `{text}` is not `host:port`"));
    let port = |digits: &str| {
        (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
            .then(|| digits.parse::<u16>().ok())
            .flatten()
    };
    if let Some(rest) = text.strip_prefix('[') {
        let (host, rest) = rest.split_once(']').ok_or_else(invalid)?;
        return match rest {
            "" => Ok((host.to_string(), None)),
            _ => Ok((
                host.to_string(),
                Some(port(rest.strip_prefix(':').ok_or_else(invalid)?).ok_or_else(invalid)?),
            )),
        };
    }
    match text.rsplit_once(':') {
        None => Ok((text.clone(), None)),
        Some((host, _)) if host.contains(':') => Ok((text.clone(), None)),
        Some((host, digits)) => Ok((host.to_string(), Some(port(digits).ok_or_else(invalid)?))),
    }
}

/// The marks that change the order letters are shown in: with them one name passes for another.
fn is_mark(c: char) -> bool {
    matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// A name a provider gave, without its marks.
pub fn plain_name(name: &str) -> String {
    name.replace(is_mark, "").trim().to_string()
}

/// `<subscription>/<server>` written down when the server was still named with its marks, as it
/// is named now.
pub fn server_name(name: &str) -> String {
    match name.split_once('/') {
        Some((subscription, server)) if server.contains(is_mark) => {
            format!("{subscription}/{}", plain_name(server))
        }
        _ => name.to_string(),
    }
}

/// Go's `os.ExpandEnv`: `$NAME` and `${NAME}`, unset ones empty.
pub fn expand_env(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let (name, next) = if let Some(braced) = after.strip_prefix('{') {
            match braced.find('}') {
                Some(end) => (&braced[..end], &braced[end + 1..]),
                None => ("", ""),
            }
        } else {
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            (&after[..end], &after[end..])
        };
        out.push_str(&std::env::var(name).unwrap_or_default());
        rest = next;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let node = |text: &str| Node::new(Value::String(text.to_string()));
        assert_eq!(
            address(&node("de.example.com:443"), "server").unwrap(),
            ("de.example.com".to_string(), Some(443))
        );
        assert_eq!(
            address(&node("[2001:db8::1]:443"), "server").unwrap(),
            ("2001:db8::1".to_string(), Some(443))
        );
        assert_eq!(
            address(&node(":7893"), "listen").unwrap(),
            (String::new(), Some(7893))
        );
        assert_eq!(
            address(&node("dns.google"), "https").unwrap(),
            ("dns.google".to_string(), None)
        );
        assert_eq!(
            address(&node("2001:db8::1"), "udp").unwrap(),
            ("2001:db8::1".to_string(), None)
        );
        assert!(address(&node("host:99999"), "server").is_err());
        assert!(address(&node("host:"), "server").is_err());
    }
}
