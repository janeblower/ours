//! Edits of the YAML text in place: the rest of the document, comments included, is kept.

use ours_json::{Node, Span, Value};

use crate::tree::{Origin, Segment};
use crate::{Error, Result, yaml};

/// `outbounds.proxy`, `route.rules[3]`.
pub fn path_text(path: &[Segment]) -> String {
    let mut text = String::new();
    for segment in path {
        match segment {
            Segment::Key(key) if text.is_empty() => text.push_str(key),
            Segment::Key(key) => {
                text.push('.');
                text.push_str(key);
            }
            Segment::Index(index) => text.push_str(&format!("[{index}]")),
        }
    }
    text
}

/// The list and the index of an object that is `count` items of a list.
fn list_items(origin: &Origin) -> Option<(&[Segment], usize)> {
    match origin.path.split_last() {
        Some((Segment::Index(index), list)) => Some((list, *index)),
        _ => None,
    }
}

/// Each object of a configuration as written: its id with its path and its YAML.
pub fn objects(source: &str, decoders: &crate::Decoders) -> Result<Value> {
    let (_, origins) = crate::load_located(source, decoders)?;
    let mut members = Vec::new();
    for origin in &origins {
        let fields = vec![
            ours_json::Member::new("path", Value::String(path_text(&origin.path))),
            ours_json::Member::new("text", Value::String(object_fragment(source, origin)?)),
        ];
        members.push(ours_json::Member::new(
            origin.id.clone(),
            Value::Object(fields),
        ));
    }
    Ok(Value::Object(members))
}

/// The text an object was written as.
pub fn object_fragment(source: &str, origin: &Origin) -> Result<String> {
    match list_items(origin) {
        Some((list, from)) if origin.count > 1 => items_fragment(source, list, from, origin.count),
        _ => fragment(source, &origin.path),
    }
}

/// The document with an object written as `text`.
pub fn replace_object(source: &str, origin: &Origin, text: &str) -> Result<String> {
    match list_items(origin) {
        Some((list, from)) if origin.count > 1 => {
            replace_items(source, list, from, origin.count, text)
        }
        _ => replace(source, &origin.path, text),
    }
}

/// The document with an object of a list moved before another of the same list, or to its end.
pub fn move_object(source: &str, origin: &Origin, before: Option<&Origin>) -> Result<String> {
    let (list, from) = list_items(origin)
        .ok_or_else(|| Error::new(format!("{} is not an item of a list", origin.id)))?;
    let to = match before {
        None => None,
        Some(before) => match list_items(before) {
            Some((other, index)) if other == list => Some(index),
            _ => {
                return Err(Error::new(format!(
                    "{} is not in the same list as {}",
                    before.id, origin.id
                )));
            }
        },
    };
    move_items(source, list, from, origin.count, to)
}

/// A node of the document and how it is written.
struct Located<'a> {
    node: &'a Node,
    /// The key the node is the value of.
    key: Option<Span>,
}

fn locate<'a>(document: &'a Node, path: &[Segment]) -> Result<Located<'a>> {
    let mut located = Located {
        node: document,
        key: None,
    };
    for segment in path {
        located = match (segment, &located.node.value) {
            (Segment::Key(key), Value::Object(members)) => {
                let member = members
                    .iter()
                    .find(|member| member.key == *key)
                    .ok_or_else(|| Error::new(format!("no `{key}` in the document")))?;
                Located {
                    node: &member.value,
                    key: Some(member.key_span),
                }
            }
            (Segment::Index(index), Value::Array(items)) => Located {
                node: items
                    .get(*index)
                    .ok_or_else(|| Error::new(format!("no item {index} in the list")))?,
                key: None,
            },
            _ => return Err(Error::new("the path does not lead into the document")),
        };
    }
    Ok(located)
}

/// Where an inline node's text ends: a flow collection with its closing bracket.
fn inline_end(source: &str, node: &Node) -> usize {
    // An empty `[]` or `{}` already ends at its bracket: past it is the next one's.
    let flow = match &node.value {
        Value::Array(items) => !items.is_empty(),
        Value::Object(members) => !members.is_empty(),
        _ => false,
    } && source[node.span.start..].starts_with(['[', '{']);
    let end = content_end(node);
    if flow {
        source[end..]
            .find([']', '}'])
            .map_or(node.span.end.max(end), |close| end + close + 1)
    } else {
        end
    }
}

/// Where the node's own text ends: its last key or scalar, not the dedent that closes it.
fn content_end(node: &Node) -> usize {
    match &node.value {
        Value::Object(members) if !members.is_empty() => members
            .iter()
            .map(|member| member.key_span.end.max(content_end(&member.value)))
            .max()
            .unwrap_or(node.span.end),
        Value::Array(items) if !items.is_empty() => {
            items.iter().map(content_end).max().unwrap_or(node.span.end)
        }
        _ => node.span.end,
    }
}

fn line_start(source: &str, at: usize) -> usize {
    source[..at].rfind('\n').map_or(0, |index| index + 1)
}

fn line_end(source: &str, at: usize) -> usize {
    source[at..]
        .find('\n')
        .map_or(source.len(), |index| at + index)
}

/// Written on its key's line: a scalar, a flow collection, or nothing.
fn inline(source: &str, located: &Located<'_>) -> bool {
    matches!(located.node.value, Value::Null)
        || located.key.is_some_and(|key| {
            line_start(source, key.end) == line_start(source, located.node.span.start)
        })
}

/// The text of the node at `path`, unindented.
pub fn fragment(source: &str, path: &[Segment]) -> Result<String> {
    let document = yaml::parse(source)?;
    let located = locate(&document, path)?;
    let node = located.node;
    if matches!(node.value, Value::Null) {
        return Ok(String::new());
    }
    let (start, end) = (node.span.start, content_end(node));
    if inline(source, &located) {
        let end = inline_end(source, node);
        return Ok(source[start..end].to_string());
    }
    let column = start - line_start(source, start);
    let text = &source[start..line_end(source, end)];
    let mut lines = text.split('\n');
    let mut out = lines.next().unwrap_or_default().to_string();
    for line in lines {
        out.push('\n');
        let indent = line.len() - line.trim_start_matches(' ').len();
        out.push_str(&line[indent.min(column)..]);
    }
    Ok(out)
}

fn indented(text: &str, column: usize) -> String {
    let pad = " ".repeat(column);
    text.split('\n')
        .map(|line| {
            if line.is_empty() {
                String::new()
            } else {
                format!("{pad}{line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A first line that opens a block mapping or sequence.
fn block_start(text: &str) -> bool {
    let first = text.lines().next().unwrap_or_default();
    first.starts_with("- ")
        || ((first.contains(": ") || first.ends_with(':'))
            && !first.starts_with(['{', '[', '"', '\'']))
}

/// The document with the node at `path` written as `text`.
pub fn replace(source: &str, path: &[Segment], text: &str) -> Result<String> {
    let document = yaml::parse(source)?;
    let located = locate(&document, path)?;
    let node = located.node;
    let text = text.trim_end_matches(['\n', ' ']);
    if inline(source, &located) {
        let Some(key) = located.key else {
            return Err(Error::new("an item written inline is edited in the source"));
        };
        // From the colon after the key to the end of the inline value, or of the line.
        let colon = key.end
            + source[key.end..]
                .find(':')
                .ok_or_else(|| Error::new("no `:` after the key"))?;
        let end = if matches!(node.value, Value::Null) {
            line_end(source, colon)
        } else {
            inline_end(source, node)
        };
        let column = key.start - line_start(source, key.start);
        let value = if text.is_empty() {
            String::new()
        } else if text.contains('\n') || block_start(text) {
            format!("\n{}", indented(text, column + 2))
        } else {
            format!(" {text}")
        };
        return Ok(format!("{}:{value}{}", &source[..colon], &source[end..]));
    }
    let start = node.span.start;
    let end = line_end(source, content_end(node));
    let column = start - line_start(source, start);
    let mut lines = text.split('\n');
    let mut replacement = lines.next().unwrap_or_default().to_string();
    for line in lines {
        replacement.push('\n');
        if !line.is_empty() {
            replacement.push_str(&" ".repeat(column));
            replacement.push_str(line);
        }
    }
    Ok(format!(
        "{}{replacement}{}",
        &source[..start],
        &source[end..]
    ))
}

/// `count` items of the block list at `path` from `from` on, as a list.
pub fn items_fragment(source: &str, path: &[Segment], from: usize, count: usize) -> Result<String> {
    let mut out = Vec::new();
    for index in from..from + count {
        let mut item_path = path.to_vec();
        item_path.push(Segment::Index(index));
        let text = fragment(source, &item_path)?;
        out.push(format!("- {}", text.replace('\n', "\n  ")));
    }
    Ok(out.join("\n"))
}

/// The document with `count` items of the block list at `path` from `from` on replaced by the
/// items of the list `text`.
pub fn replace_items(
    source: &str,
    path: &[Segment],
    from: usize,
    count: usize,
    text: &str,
) -> Result<String> {
    let document = yaml::parse(source)?;
    let located = locate(&document, path)?;
    let Value::Array(items) = &located.node.value else {
        return Err(Error::new("not a list"));
    };
    if count == 0 || from + count > items.len() || inline(source, &located) {
        return Err(Error::new("these items are edited in the source"));
    }
    let start = line_start(source, items[from].span.start);
    let end = line_end(source, content_end(&items[from + count - 1]));
    let dash = source[start..].find('-').unwrap_or(0);
    let text = text.trim_end_matches(['\n', ' ']);
    if !text.starts_with("- ") && text != "-" {
        return Err(Error::new(
            "expected a list of rules, each starting with `- `",
        ));
    }
    Ok(format!(
        "{}{}{}",
        &source[..start],
        indented(text, dash),
        &source[end..]
    ))
}

/// The start of the comment lines directly above the line at `start`.
fn with_comments_above(source: &str, mut start: usize) -> usize {
    while start > 0 {
        let above = line_start(source, start - 1);
        if !source[above..start].trim_start().starts_with('#') {
            break;
        }
        start = above;
    }
    start
}

/// The document with `count` items of the block list at `path` from `from` on moved before
/// item `to` (the list's length for the end).
pub fn move_items(
    source: &str,
    path: &[Segment],
    from: usize,
    count: usize,
    to: Option<usize>,
) -> Result<String> {
    let document = yaml::parse(source)?;
    let located = locate(&document, path)?;
    let Value::Array(items) = &located.node.value else {
        return Err(Error::new("not a list"));
    };
    let to = to.unwrap_or(items.len());
    if count == 0
        || from + count > items.len()
        || to > items.len()
        || (from..=from + count).contains(&to)
    {
        return Ok(source.to_string());
    }
    if inline(source, &located) {
        return Err(Error::new(
            "a list written inline is reordered in the source",
        ));
    }
    // An item runs from the comments right above its `-` to the line before the next item.
    let starts: Vec<usize> = items
        .iter()
        .map(|item| with_comments_above(source, line_start(source, item.span.start)))
        .collect();
    let end_of_list = (line_end(source, content_end(located.node)) + 1).min(source.len());
    let bound = |index: usize| {
        if index < items.len() {
            starts[index]
        } else {
            end_of_list
        }
    };
    let mut block = source[bound(from)..bound(from + count)].to_string();
    if !block.ends_with('\n') {
        block.push('\n');
    }
    let at = bound(to);
    let mut out = String::with_capacity(source.len() + 1);
    if to < from {
        out.push_str(&source[..at]);
        out.push_str(&block);
        out.push_str(&source[at..bound(from)]);
        out.push_str(&source[bound(from + count)..]);
    } else {
        out.push_str(&source[..bound(from)]);
        let middle = &source[bound(from + count)..at];
        out.push_str(middle);
        if !middle.is_empty() && !middle.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&block);
        out.push_str(&source[at..]);
    }
    Ok(out)
}

/// A build error of the loaded configuration placed at what it names: an entity, a rule, an
/// inbound named in a rule, a log setting. The message drops the index the runtime counts
/// rules by, which the written rules do not follow. `None` when it names nothing written.
pub fn place(source: &str, origins: &[Origin], message: &str) -> Option<Error> {
    let document = yaml::parse(source).ok()?;
    let at = |path: &[Segment], text: String| {
        let located = locate(&document, path).ok()?;
        Some(Error::at_span(
            located.key.unwrap_or(located.node.span),
            text,
        ))
    };
    let origin = |id: &str| origins.iter().find(|origin| origin.id == id);
    if let Some((_, rest)) = message.split_once(" names inbound `")
        && let Some((name, _)) = rest.split_once('`')
        && let Some(span) = scalar_under(&document.value, "inbound", name)
    {
        return Some(Error::at_span(span, message.to_string()));
    }
    for (prefix, id, word) in [
        ("outbound `", "outbound", "outbound"),
        ("inbound `", "inbound", "inbound"),
        ("endpoint `", "endpoint", "endpoint"),
    ] {
        if let Some((name, rest)) = message
            .strip_prefix(prefix)
            .and_then(|rest| rest.split_once('`'))
        {
            let origin = origin(&format!("{id}[{name}]"))?;
            let word = if origin.path.first() == Some(&Segment::key("groups")) {
                "group"
            } else {
                word
            };
            let text = format!("{word} `{name}`{rest}");
            if id == "outbound" && rest.starts_with(": `detour` is not supported") {
                let mut path = origin.path.clone();
                path.extend([Segment::key("dial"), Segment::key("detour")]);
                if let Some(error) = at(&path, text.clone()) {
                    return Some(error);
                }
            }
            return at(&origin.path, text);
        }
    }
    for (prefixes, id, word) in [
        (&["parse rule["][..], "route.rules", "rule"),
        (
            &["parse dns rule[", "validate dns rule[", "dns rule["][..],
            "dns.rules",
            "dns rule",
        ),
    ] {
        let Some(rest) = prefixes
            .iter()
            .find_map(|prefix| message.strip_prefix(prefix))
        else {
            continue;
        };
        let (index, rest) = rest.split_once("]: ")?;
        let origin = origin(&format!("{id}[{index}]"))?;
        return at(&origin.path, format!("{word}: {rest}"));
    }
    for key in ["level", "output", "format"] {
        if message.starts_with(&format!("log.{key}: ")) {
            return at(
                &[Segment::key("log"), Segment::key(key)],
                message.to_string(),
            );
        }
    }
    None
}

/// The span of the first `key: value` (or `key: [value]`) with a value of `name`, anywhere.
fn scalar_under(value: &Value, key: &str, name: &str) -> Option<Span> {
    let named = |node: &Node| matches!(&node.value, Value::String(text) if text == name);
    match value {
        Value::Object(members) => members.iter().find_map(|member| {
            if member.key == key {
                match &member.value.value {
                    Value::Array(items) => {
                        items.iter().find(|item| named(item)).map(|item| item.span)
                    }
                    _ if named(&member.value) => Some(member.value.span),
                    _ => None,
                }
            } else {
                None
            }
            .or_else(|| scalar_under(&member.value.value, key, name))
        }),
        Value::Array(items) => items
            .iter()
            .find_map(|item| scalar_under(&item.value, key, name)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = "\
# top comment
outbounds:
  direct:
    direct:
  proxy:
    # about proxy
    trojan:
      server: a.example:443
      password: x
route:
  rules:
    # first
    - match:
        port: 853
      to: block
    - match:
        domain: b.example
      to:
        outbound: proxy
    - to: hijack-dns
  final:
    outbound: direct
";

    fn decoders() -> crate::Decoders {
        use ours_config::dialer;
        use ours_config::options::DirectOutboundOptions;
        use ours_mod_trojan::options::TrojanOutboundOptions;
        let outbounds: Vec<(_, _, ours_api::config::BlockDecoder)> = vec![
            ("outbounds", "direct", dialer::<DirectOutboundOptions>),
            ("outbounds", "trojan", dialer::<TrojanOutboundOptions>),
        ];
        ours_kernel::modules::own(crate::Decoders::new(outbounds, Vec::new())).with_sections(vec![
            (
                "route.rules",
                Some(ours_api::ComponentKind::Route),
                ours_mod_router::syntax::route_rules,
            ),
        ])
    }

    fn path(segments: &[&str]) -> Vec<Segment> {
        segments
            .iter()
            .map(|segment| {
                segment
                    .parse()
                    .map_or_else(|_| Segment::key(segment), Segment::Index)
            })
            .collect()
    }

    #[test]
    fn fragments_are_unindented() {
        assert_eq!(
            fragment(SOURCE, &path(&["outbounds", "proxy"])).unwrap(),
            "trojan:\n  server: a.example:443\n  password: x"
        );
        assert_eq!(
            fragment(SOURCE, &path(&["route", "rules", "1"])).unwrap(),
            "match:\n  domain: b.example\nto:\n  outbound: proxy"
        );
        assert_eq!(
            fragment(SOURCE, &path(&["route", "rules", "0", "to"])).unwrap(),
            "block"
        );
        assert_eq!(
            fragment(SOURCE, &path(&["outbounds", "direct", "direct"])).unwrap(),
            ""
        );
    }

    #[test]
    fn replacing_keeps_the_rest() {
        let edited = replace(
            SOURCE,
            &path(&["outbounds", "proxy"]),
            "trojan:\n  server: c.example:443\n  password: y\n",
        )
        .unwrap();
        assert!(edited.contains("# top comment\n") && edited.contains("    # about proxy\n    trojan:\n      server: c.example:443\n      password: y\nroute:"), "{edited}");
        let item = replace(
            SOURCE,
            &path(&["route", "rules", "0"]),
            "match:\n  port: 443\nto: block",
        )
        .unwrap();
        assert!(
            item.contains(
                "    # first\n    - match:\n        port: 443\n      to: block\n    - match:"
            ),
            "{item}"
        );
        let scalar = replace(
            SOURCE,
            &path(&["route", "rules", "0", "to"]),
            "outbound: proxy",
        )
        .unwrap();
        assert!(
            scalar.contains("      to:\n        outbound: proxy\n    - match:"),
            "{scalar}"
        );
        let empty = replace(
            SOURCE,
            &path(&["outbounds", "direct", "direct"]),
            "interface: eth0",
        )
        .unwrap();
        assert!(
            empty.contains("  direct:\n    direct:\n      interface: eth0\n  proxy:"),
            "{empty}"
        );
        for text in [&edited, &item, &scalar] {
            crate::load(text, &decoders())
                .unwrap_or_else(|error| panic!("{}\n{text}", error.located(text.as_bytes())));
        }
    }

    #[test]
    fn several_items_are_edited_as_a_list() {
        let rules = path(&["route", "rules"]);
        assert_eq!(
            items_fragment(SOURCE, &rules, 1, 2).unwrap(),
            "- match:\n    domain: b.example\n  to:\n    outbound: proxy\n- to: hijack-dns"
        );
        let edited = replace_items(
            SOURCE,
            &rules,
            1,
            2,
            "- match:\n    domain: c.example\n  to: block\n",
        )
        .unwrap();
        assert!(edited.contains("      to: block\n    - match:\n        domain: c.example\n      to: block\n  final:"), "{edited}");
        crate::load(&edited, &decoders()).unwrap();
    }

    #[test]
    fn moving_items_keeps_their_comments() {
        let moved = move_items(SOURCE, &path(&["route", "rules"]), 0, 1, Some(2)).unwrap();
        assert!(moved.contains("  rules:\n    - match:\n        domain: b.example\n      to:\n        outbound: proxy\n    # first\n    - match:\n        port: 853\n      to: block\n    - to: hijack-dns\n  final:"), "{moved}");
        let to_end = move_items(SOURCE, &path(&["route", "rules"]), 0, 1, None).unwrap();
        assert!(to_end.contains("    - to: hijack-dns\n    # first\n    - match:\n        port: 853\n      to: block\n  final:"), "{to_end}");
        let back = move_items(SOURCE, &path(&["route", "rules"]), 2, 1, Some(0)).unwrap();
        assert!(
            back.contains("  rules:\n    - to: hijack-dns\n    # first\n    - match:"),
            "{back}"
        );
        for text in [&moved, &to_end, &back] {
            crate::load(text, &decoders())
                .unwrap_or_else(|error| panic!("{}\n{text}", error.located(text.as_bytes())));
        }
    }
}
