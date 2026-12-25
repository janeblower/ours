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

/// Where the node's own text ends: its last key, scalar or bracket, not the dedent that closes it.
fn content_end(source: &str, node: &Node) -> usize {
    let last = match &node.value {
        Value::Object(members) => members
            .iter()
            .map(|member| member.key_span.end.max(content_end(source, &member.value)))
            .max(),
        Value::Array(items) => items.iter().map(|item| content_end(source, item)).max(),
        _ => None,
    };
    match last {
        _ if is_flow(source, node) => flow_end(source, last.unwrap_or(node.span.start + 1)),
        Some(last) => last,
        // A block scalar's span takes the line breaks after it.
        None => {
            let text = &source[node.span.start..node.span.end];
            node.span.start + quoted(text).unwrap_or(text.trim_end().len())
        }
    }
}

/// The length of the quoted scalar `text` starts with: its span takes a comment after it.
fn quoted(text: &str) -> Option<usize> {
    let quote = text.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let mut chars = text.char_indices().skip(1).peekable();
    while let Some((at, c)) = chars.next() {
        if c == '\\' && quote == '"' {
            chars.next();
        } else if c == quote && (quote == '"' || chars.next_if(|(_, c)| *c == quote).is_none()) {
            return Some(at + 1);
        }
    }
    None
}

/// Past the bracket that closes the flow collection whose last member ends at `from`.
fn flow_end(source: &str, from: usize) -> usize {
    let mut comment = false;
    source[from..]
        .find(|c| {
            comment = c == '#' || comment && c != '\n';
            !comment && matches!(c, ']' | '}')
        })
        .map_or(from, |close| from + close + 1)
}

fn line_start(source: &str, at: usize) -> usize {
    source[..at].rfind('\n').map_or(0, |index| index + 1)
}

/// The end of the line's text, before its line break.
fn line_end(source: &str, at: usize) -> usize {
    let line = source[at..].split('\n').next().unwrap_or_default();
    at + line.trim_end_matches('\r').len()
}

fn next_line(source: &str, at: usize) -> usize {
    source[at..]
        .find('\n')
        .map_or(source.len(), |index| at + index + 1)
}

/// `text` with the line breaks of `source`.
fn line_breaks(source: &str, text: &str) -> String {
    let text = text.replace("\r\n", "\n");
    if source.contains("\r\n") {
        text.replace('\n', "\r\n")
    } else {
        text
    }
}

/// Where the `-` of each item of a block list is: a comment may stand between it and the item.
fn dashes(source: &str, list: &Node, items: &[Node]) -> Vec<usize> {
    let mut at = list.span.start;
    items
        .iter()
        .map(|item| {
            while !source[at..].trim_start_matches(' ').starts_with('-') && at < item.span.start {
                at = next_line(source, at);
            }
            let dash = source.len() - source[at..].trim_start_matches(' ').len();
            at = next_line(source, content_end(source, item));
            dash
        })
        .collect()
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
    let (start, end) = (node.span.start, content_end(source, node));
    if inline(source, &located) {
        return Ok(source[start..end].to_string());
    }
    Ok(unindented(source, start, end))
}

/// The lines from `start` to that of `end`, less the column of `start`.
fn unindented(source: &str, start: usize, end: usize) -> String {
    let column = start - line_start(source, start);
    let text = &source[start..line_end(source, end)];
    let mut lines = text.split('\n');
    let mut out = lines.next().unwrap_or_default().to_string();
    for line in lines {
        out.push('\n');
        let indent = line.len() - line.trim_start_matches(' ').len();
        out.push_str(&line[indent.min(column)..]);
    }
    out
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
        || first == "-"
        || match first.starts_with(['"', '\'']) {
            // A key in quotes, or a string.
            true => yaml::parse(first).is_ok_and(|node| matches!(node.value, Value::Object(_))),
            false => {
                (first.contains(": ") || first.ends_with(':')) && !first.starts_with(['{', '['])
            }
        }
}

/// The document with the node at `path` written as `text`.
pub fn replace(source: &str, path: &[Segment], text: &str) -> Result<String> {
    let document = yaml::parse(source)?;
    let located = locate(&document, path)?;
    let node = located.node;
    let text = text.trim_end();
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
            let line = &source[colon..line_end(source, colon)];
            colon + line.find(" #").unwrap_or(line.len())
        } else {
            content_end(source, node)
        };
        let column = key.start - line_start(source, key.start);
        let value = if text.is_empty() {
            String::new()
        } else if text.contains('\n') || block_start(text) {
            format!("\n{}", indented(text, column + 2))
        } else {
            format!(" {text}")
        };
        // A comment after the old value stays on the key's line.
        let comment = &source[end..line_end(source, end)];
        let (comment, end) = match value.starts_with('\n') && comment.trim_start().starts_with('#')
        {
            true => (comment, end + comment.len()),
            false => ("", end),
        };
        return Ok(format!(
            "{}:{comment}{}{}",
            &source[..colon],
            line_breaks(source, &value),
            &source[end..]
        ));
    }
    let start = node.span.start;
    let end = line_end(source, content_end(source, node));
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
        "{}{}{}",
        &source[..start],
        line_breaks(source, &replacement),
        &source[end..]
    ))
}

/// The items of a list written as a block, and the `-` of each.
fn block_items<'a>(source: &str, located: &Located<'a>) -> Result<(&'a [Node], Vec<usize>)> {
    let Value::Array(items) = &located.node.value else {
        return Err(Error::new("not a list"));
    };
    if inline(source, located) || source[located.node.span.start..].starts_with('[') {
        return Err(Error::new("a list written inline is edited in the source"));
    }
    let dashes = dashes(source, located.node, items);
    if !source[line_start(source, dashes[0])..dashes[0]]
        .trim()
        .is_empty()
    {
        return Err(Error::new(
            "a list that starts on the line of its `-` is edited in the source",
        ));
    }
    Ok((items, dashes))
}

/// `count` items of the block list at `path` from `from` on, as a list.
pub fn items_fragment(source: &str, path: &[Segment], from: usize, count: usize) -> Result<String> {
    let document = yaml::parse(source)?;
    let (items, dashes) = block_items(source, &locate(&document, path)?)?;
    if count == 0 || from + count > items.len() {
        return Err(Error::new("no such items in the list"));
    }
    let end = content_end(source, &items[from + count - 1]);
    Ok(unindented(source, dashes[from], end))
}

/// The document without item `index` of the block list at `path` and the comments right above it.
pub fn remove_item(source: &str, path: &[Segment], index: usize) -> Result<String> {
    let document = yaml::parse(source)?;
    let located = locate(&document, path)?;
    let (items, dashes) = block_items(source, &located)?;
    let item = items
        .get(index)
        .ok_or_else(|| Error::new(format!("no item {index} in the list")))?;
    let start = with_comments_above(source, line_start(source, dashes[index]));
    let rest = &source[next_line(source, content_end(source, item))..];
    match located.key {
        // Without items the list is written on its key's line, or it would read back as null.
        Some(key) if items.len() == 1 => {
            let colon = source[key.end..]
                .find(':')
                .map(|colon| key.end + colon + 1)
                .ok_or_else(|| Error::new("no `:` after the key"))?;
            Ok(format!(
                "{} []{}{rest}",
                &source[..colon],
                &source[colon..start]
            ))
        }
        _ => Ok(format!("{}{rest}", &source[..start])),
    }
}

/// Whether `node` is written in brackets rather than as a block.
fn is_flow(source: &str, node: &Node) -> bool {
    matches!(node.value, Value::Object(_) | Value::Array(_))
        && source[node.span.start..].starts_with(['[', '{'])
}

fn is_empty(node: &Node) -> bool {
    match &node.value {
        Value::Null => true,
        Value::Object(members) => members.is_empty(),
        Value::Array(items) => items.is_empty(),
        _ => false,
    }
}

/// The document with every flow collection on the way to `path`, and the one there, written as a
/// block; an empty one stays.
fn unflowed(source: &str, path: &[Segment]) -> Result<String> {
    let mut source = source.to_string();
    for depth in 0..=path.len() {
        let document = yaml::parse(&source)?;
        let Ok(located) = locate(&document, &path[..depth]) else {
            break;
        };
        let node = located.node;
        if !is_flow(&source, node) || is_empty(node) {
            continue;
        }
        let end = content_end(&source, node);
        let written = &source[node.span.start..end];
        if written.contains('\n') && written.contains('#') {
            return Err(Error::at_span(
                node.span,
                "written in brackets with comments: edit it in the source",
            ));
        }
        let mut text = block(&node.value);
        if !inline(&source, &located) {
            text.push_str(&source[end..line_end(&source, end)]);
        }
        source = replace(&source, &path[..depth], &text)?;
    }
    Ok(source)
}

/// `text`, a candidate for a string, reads back as `string` after a key and as an item.
fn reads_as(text: &str, string: &str) -> bool {
    let value = |source: String, path: &[Segment]| {
        let document = yaml::parse(&source).ok()?;
        let node = locate(&document, path).ok()?.node;
        Some(matches!(&node.value, Value::String(text) if text == string))
    };
    value(format!("k: {text}\nl: 1\n"), &[Segment::key("k")]) == Some(true)
        && value(format!("- {text}\n- 1\n"), &[Segment::Index(0)]) == Some(true)
}

/// `string` as a YAML scalar: plain when it reads back as the same string, quoted otherwise.
fn scalar(string: &str) -> String {
    let single = format!("'{}'", string.replace('\'', "''"));
    [string.to_string(), single]
        .into_iter()
        .find(|text| !text.contains(['\n', '\r']) && reads_as(text, string))
        .unwrap_or_else(|| {
            let double = ours_json::to_string_pretty(&Value::String(string.to_string()));
            double.trim_end().to_string()
        })
}

/// `key` as it is written before its colon.
fn key_text(key: &str) -> String {
    let reads = yaml::parse(&format!("{key}: 1\n")).is_ok_and(
        |document| matches!(&document.value, Value::Object(members) if members.len() == 1 && members[0].key == key),
    );
    match reads && !key.contains('\n') {
        true => key.to_string(),
        false => scalar(key),
    }
}

/// `value` as YAML text: collections as blocks, null as nothing.
pub fn block(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(value) => value.to_string(),
        Value::Number(number) => number.as_str().to_string(),
        Value::String(text) => scalar(text),
        Value::Array(items) if items.is_empty() => "[]".to_string(),
        Value::Array(items) => items
            .iter()
            .map(|item| list_item(&block(&item.value)))
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Object(members) if members.is_empty() => "{}".to_string(),
        Value::Object(members) => members
            .iter()
            .map(|member| member_text(&member.key, &block(&member.value.value)))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

/// `value` as a member's YAML: on the line of its key, or indented below it.
fn member_text(key: &str, value: &str) -> String {
    let (key, value) = (key_text(key), value.trim_end());
    if value.contains('\n') || block_start(value) {
        format!("{key}:\n{}", indented(value, 2))
    } else {
        format!("{key}: {value}").trim_end().to_string()
    }
}

/// `value` as an item of a list, its further lines brought under the first. One written with them
/// already there does not read on its own.
fn list_item(value: &str) -> String {
    let value = value.trim_end();
    match value.split_once('\n') {
        Some((first, rest)) if yaml::parse(value).is_ok() => {
            format!("- {first}\n{}", indented(rest, 2))
        }
        _ => format!("- {value}").trim_end().to_string(),
    }
}

/// The document with the value at `path` written as `text`, the keys leading to it added when
/// missing.
pub fn set(source: &str, path: &[Segment], text: &str) -> Result<String> {
    let Some((last, parent)) = path.split_last() else {
        return Err(Error::new("the path names no value"));
    };
    let document = yaml::parse(source)?;
    if let Ok(located) = locate(&document, path) {
        let in_flow = (0..path.len()).any(|depth| {
            locate(&document, &path[..depth]).is_ok_and(|above| is_flow(source, above.node))
        });
        // In brackets only a value after a key, with an end of its own, is replaced alone.
        if in_flow
            && (located.key.is_none()
                || matches!(located.node.value, Value::Null)
                || text.contains([',', '[', ']', '{', '}', '#', '\n'])
                || block_start(text))
        {
            return replace(&unflowed(source, parent)?, path, text);
        }
        return replace(source, path, text);
    }
    let key = match last {
        Segment::Key(key) => key,
        Segment::Index(index) => {
            return Err(Error::new(format!("no item {index} in the list")));
        }
    };
    let member = member_text(key, text);
    let Ok(located) = locate(&document, parent) else {
        return set(source, parent, &member);
    };
    let node = located.node;
    match &node.value {
        Value::Null if parent.is_empty() => Ok(format!(
            "{}{}\n",
            match source.trim_end() {
                "" => String::new(),
                comments => format!("{comments}\n"),
            },
            line_breaks(source, &member)
        )),
        Value::Object(_) if parent.is_empty() && is_empty(node) => replace(source, parent, &member),
        Value::Null | Value::Object(_) if is_empty(node) => set(source, parent, &member),
        Value::Object(_) if is_flow(source, node) => set(&unflowed(source, parent)?, path, text),
        Value::Object(members) => {
            let first = members[0].key_span.start;
            // At the end of the document, comments there included, or of the block.
            let at = match parent.is_empty() {
                true => source.trim_end().len(),
                false => line_end(source, content_end(source, node)),
            };
            let added = indented(&format!("\n{member}"), first - line_start(source, first));
            let newline = line_breaks(source, "\n");
            let rest = match &source[at..] {
                "" => &newline,
                rest => rest,
            };
            Ok(format!(
                "{}{}{rest}",
                &source[..at],
                line_breaks(source, &added)
            ))
        }
        _ => Err(Error::at_span(
            node.span,
            format!("`{}` is one value: it has no keys", path_text(parent)),
        )),
    }
}

/// The document with a value written short, as the one of its `key`, written as a mapping with it:
/// `oisd: https://…` for `oisd: {url: https://…}`.
pub fn expand(source: &str, path: &[Segment], key: &str) -> Result<String> {
    let document = yaml::parse(source)?;
    match locate(&document, path) {
        Ok(located) if !matches!(located.node.value, Value::Null | Value::Object(_)) => {
            set(source, path, &member_text(key, &fragment(source, path)?))
        }
        _ => Ok(source.to_string()),
    }
}

/// The document with `item` in the list at `path`, before its item `index` or at the end. What is
/// written there without a list becomes its first item.
pub fn insert(source: &str, path: &[Segment], index: Option<usize>, item: &str) -> Result<String> {
    let source = &unflowed(source, path)?;
    let document = yaml::parse(source)?;
    let item = list_item(item);
    let place = |count: usize| match index {
        Some(index) if index > count => Err(Error::new(format!("no item {index} in the list"))),
        index => Ok(index.unwrap_or(count)),
    };
    let Ok(located) = locate(&document, path) else {
        place(0)?;
        return set(source, path, &item);
    };
    match &located.node.value {
        Value::Null | Value::Array(_) if is_empty(located.node) => {
            place(0)?;
            set(source, path, &item)
        }
        Value::Object(_) => Err(Error::at_span(located.node.span, "not a list")),
        Value::Array(_) => {
            let (items, dashes) = block_items(source, &located)?;
            let index = place(items.len())?;
            let column = dashes[0] - line_start(source, dashes[0]);
            let text = line_breaks(source, &indented(&item, column));
            if index < items.len() {
                let at = with_comments_above(source, line_start(source, dashes[index]));
                let newline = line_breaks(source, "\n");
                return Ok(format!("{}{text}{newline}{}", &source[..at], &source[at..]));
            }
            let at = line_end(source, content_end(source, located.node));
            let newline = line_breaks(source, "\n");
            Ok(format!("{}{newline}{text}{}", &source[..at], &source[at..]))
        }
        _ => {
            let mut items = vec![list_item(&fragment(source, path)?)];
            items.insert(place(1)?, item);
            set(source, path, &items.join("\n"))
        }
    }
}

/// The document without the key or the item at `path` and the comments right above it.
pub fn remove(source: &str, path: &[Segment]) -> Result<String> {
    let Some((last, parent)) = path.split_last() else {
        return Err(Error::new("the path names no value"));
    };
    let source = &unflowed(source, parent)?;
    let document = yaml::parse(source)?;
    let above = locate(&document, parent)?;
    match last {
        Segment::Index(0)
            if !matches!(
                above.node.value,
                Value::Null | Value::Object(_) | Value::Array(_)
            ) =>
        {
            set(source, parent, "[]")
        }
        Segment::Index(index) => {
            locate(&document, path)?;
            remove_item(source, parent, *index)
        }
        Segment::Key(key) => {
            locate(&document, path)?;
            remove_member(source, &above, key)
        }
    }
}

fn remove_member(source: &str, above: &Located<'_>, key: &str) -> Result<String> {
    let Value::Object(members) = &above.node.value else {
        return Err(Error::new("not a mapping"));
    };
    let index = members
        .iter()
        .position(|member| member.key == key)
        .ok_or_else(|| Error::new(format!("no `{key}` in the document")))?;
    let member = &members[index];
    let end = member.key_span.end.max(content_end(source, &member.value));
    let line = line_start(source, member.key_span.start);
    let start = with_comments_above(source, line);
    let rest = &source[next_line(source, end)..];
    // The first key of a list's item stands after its `-`, which stays.
    let after_dash = !source[line..member.key_span.start].trim().is_empty();
    if members.len() == 1 {
        return match above.key {
            Some(key) => {
                let colon = source[key.end..]
                    .find(':')
                    .map(|colon| key.end + colon + 1)
                    .ok_or_else(|| Error::new("no `:` after the key"))?;
                Ok(format!(
                    "{} {{}}{}{rest}",
                    &source[..colon],
                    &source[colon..start]
                ))
            }
            None if after_dash => Ok(format!(
                "{}{{}}{}",
                &source[..member.key_span.start],
                &source[line_end(source, end)..]
            )),
            None => Ok(format!("{}{rest}", &source[..start])),
        };
    }
    if after_dash {
        let next = with_comments_above(
            source,
            line_start(source, members[index + 1].key_span.start),
        );
        return Ok(format!(
            "{}{}",
            &source[..member.key_span.start],
            source[next..].trim_start_matches(' ')
        ));
    }
    Ok(format!("{}{rest}", &source[..start]))
}

/// Where the key or the item at `path` is written: its line and column, from 1.
pub fn position(source: &str, path: &[Segment]) -> Result<(usize, usize)> {
    let document = yaml::parse(source)?;
    let located = locate(&document, path)?;
    Ok(located
        .key
        .unwrap_or(located.node.span)
        .line_column(source.as_bytes()))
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
    let (items, dashes) = block_items(source, &located)?;
    if count == 0 || from + count > items.len() {
        return Err(Error::new("these items are edited in the source"));
    }
    let start = line_start(source, dashes[from]);
    let end = line_end(source, content_end(source, &items[from + count - 1]));
    let text = text.trim_end();
    let first = text.lines().next().unwrap_or_default();
    if !first.starts_with("- ") && first != "-" {
        return Err(Error::new(
            "expected a list of rules, each starting with `- `",
        ));
    }
    Ok(format!(
        "{}{}{}",
        &source[..start],
        line_breaks(source, &indented(text, dashes[from] - start)),
        &source[end..]
    ))
}

/// The start of the comment lines directly above the line at `start`; one indented deeper is of
/// what is above it.
fn with_comments_above(source: &str, mut start: usize) -> usize {
    let indent = |at: usize| source[at..].len() - source[at..].trim_start_matches(' ').len();
    let column = indent(start);
    while start > 0 {
        let above = line_start(source, start - 1);
        if !source[above..start].trim_start().starts_with('#') || indent(above) > column {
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
    let (items, dashes) = block_items(source, &located)?;
    // An item runs from the comments right above its `-` to the line before the next item.
    let starts: Vec<usize> = dashes
        .into_iter()
        .map(|dash| with_comments_above(source, line_start(source, dash)))
        .collect();
    let end_of_list = next_line(source, content_end(source, located.node));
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
        ours_kernel::modules::own(crate::Decoders::new(outbounds, Vec::new())).and_section(
            "route.rules",
            Some(ours_api::ComponentKind::Route),
            ours_mod_router::syntax::route_rules,
        )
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

    /// Items whose content starts below their `-`, with comments of every kind between them.
    const COMMENTED: &str = "\
route:
  rules: # the rules
  # first
  - # about first
    to: a
    # of first

  # second
  -
    to: [b,
      c] # of second
  # third
  - to: d
  # last
  final: x
";

    #[test]
    fn a_list_in_the_column_of_its_key_is_taken_whole() {
        let rules = path(&["route", "rules"]);
        let list = fragment(COMMENTED, &rules).unwrap();
        assert!(
            list.starts_with("- # about first\n  to: a\n") && list.ends_with("\n- to: d"),
            "{list}"
        );
        assert_eq!(replace(COMMENTED, &rules, &list).unwrap(), COMMENTED);
        let two = items_fragment(COMMENTED, &rules, 1, 2).unwrap();
        assert_eq!(two, "-\n  to: [b,\n    c] # of second\n# third\n- to: d");
        assert_eq!(
            replace_items(COMMENTED, &rules, 1, 2, &two).unwrap(),
            COMMENTED
        );
        let replaced = replace_items(COMMENTED, &rules, 0, 1, "- to: e").unwrap();
        assert!(
            replaced.contains("  # first\n  - to: e\n    # of first\n\n  # second\n  -\n"),
            "{replaced}"
        );
        let moved = move_items(COMMENTED, &rules, 1, 1, Some(0)).unwrap();
        assert!(
            moved.contains(
                "# the rules\n  # second\n  -\n    to: [b,\n      c] # of second\n  # first\n  - # about"
            ),
            "{moved}"
        );
    }

    #[test]
    fn an_item_is_removed_with_the_comments_right_above_it() {
        let rules = path(&["route", "rules"]);
        let first = "  # first\n  - # about first\n    to: a\n";
        let second = "  # second\n  -\n    to: [b,\n      c] # of second\n";
        let third = "  # third\n  - to: d\n";
        for (index, item) in [first, second, third].into_iter().enumerate() {
            for source in [COMMENTED.to_string(), COMMENTED.replace('\n', "\r\n")] {
                let left = remove_item(&source, &rules, index).unwrap();
                assert_eq!(left.replace("\r\n", "\n"), COMMENTED.replace(item, ""));
                assert_eq!(left.contains('\r'), source.contains('\r'));
            }
        }
        let mut left = COMMENTED.to_string();
        for _ in 0..3 {
            left = remove_item(&left, &rules, 0).unwrap();
        }
        assert_eq!(
            left,
            "route:\n  rules: [] # the rules\n    # of first\n\n  # last\n  final: x\n"
        );
        assert!(remove_item(&left, &rules, 0).is_err());
        assert!(remove_item("a: [1, 2]\n", &path(&["a"]), 0).is_err());
        assert!(remove_item("a:\n  [1, 2]\n", &path(&["a"]), 0).is_err());
    }

    #[test]
    fn a_flow_collection_ends_at_its_own_bracket() {
        let source = "a: {b: [[x], [y # ]\n  ]], c: {d: e}, }\nf: 1\n";
        assert_eq!(replace(source, &path(&["a"]), "z").unwrap(), "a: z\nf: 1\n");
        assert_eq!(fragment(source, &path(&["a", "c"])).unwrap(), "{d: e}");
    }

    #[test]
    fn an_edit_keeps_crlf() {
        let edited = replace(
            "a:\r\n- b\r\n- c: |\r\n    d\r\ne:\r\nf: 1\r\n",
            &path(&["e"]),
            "g: 1\nh: 2",
        )
        .unwrap();
        assert_eq!(
            edited,
            "a:\r\n- b\r\n- c: |\r\n    d\r\ne:\r\n  g: 1\r\n  h: 2\r\nf: 1\r\n"
        );
        assert_eq!(
            replace(&edited, &path(&["a"]), "- i\n- j").unwrap(),
            "a:\r\n- i\r\n- j\r\ne:\r\n  g: 1\r\n  h: 2\r\nf: 1\r\n"
        );
    }

    #[test]
    fn a_value_is_set_with_the_rest_kept() {
        let source = "# mine\nadblock:\n  lists:\n    oisd: https://big.example # large\n    own:\n      # where it is\n      url: ${LIST_URL}\n      update_interval: 12h # often\n  rules: []\n# end\n";
        let own = path(&["adblock", "lists", "own", "enabled"]);
        let off = set(source, &own, "false").unwrap();
        assert_eq!(
            off,
            source.replace("# often\n", "# often\n      enabled: false\n")
        );
        assert_eq!(
            set(&off, &own, "true").unwrap(),
            off.replace("enabled: false", "enabled: true")
        );
        // A key of a list written as one value: refused, or that value named first.
        let oisd = path(&["adblock", "lists", "oisd"]);
        let enabled = path(&["adblock", "lists", "oisd", "enabled"]);
        let error = set(source, &enabled, "false").unwrap_err();
        assert!(error.message.contains("is one value"), "{error}");
        let expanded = expand(source, &oisd, "url").unwrap();
        assert_eq!(
            set(&expanded, &enabled, "false").unwrap(),
            source.replace(
                "oisd: https://big.example # large\n",
                "oisd: # large\n      url: https://big.example\n      enabled: false\n"
            )
        );
        assert_eq!(expand(&expanded, &oisd, "url").unwrap(), expanded);
        for (source, expected) in [
            ("", "a:\n  b: 1\n"),
            ("# only\n", "# only\na:\n  b: 1\n"),
            ("{}\n", "a:\n  b: 1\n"),
            ("a: {}\n", "a:\n  b: 1\n"),
            ("a:\nc: 2\n", "a:\n  b: 1\nc: 2\n"),
            (
                "a: {c: 2, d: [x, 'y z']}\n",
                "a:\n  c: 2\n  d:\n    - x\n    - y z\n  b: 1\n",
            ),
            ("a: {b: 2, c: 3}\n", "a: {b: 1, c: 3}\n"),
            ("a:\r\n  c: 2\r\n", "a:\r\n  c: 2\r\n  b: 1\r\n"),
            ("a:\n  c:", "a:\n  c:\n  b: 1\n"),
        ] {
            assert_eq!(
                set(source, &path(&["a", "b"]), "1").unwrap(),
                expected,
                "{source:?}"
            );
        }
        assert!(set("a:\n  - b\n", &path(&["a", "4"]), "c").is_err());
    }

    #[test]
    fn an_edit_keeps_what_stands_next_to_the_value() {
        for (source, segments, text, expected) in [
            ("a: [1,\n  2]\n", &["a", "0"][..], "5", "a:\n  - 5\n  - 2\n"),
            (
                "a: {b: null, c: 3}\n",
                &["a", "b"],
                "1",
                "a:\n  b: 1\n  c: 3\n",
            ),
            ("a: 'x' # why\n", &["a"], "y", "a: y # why\n"),
            ("a: \"x\\\"#\" # why\n", &["a"], "y", "a: y # why\n"),
            ("a: # why\n", &["a"], "y", "a: y # why\n"),
            ("a: # why\n", &["a", "b"], "1", "a: # why\n  b: 1\n"),
            ("a: {} # why\n", &["a", "b"], "1", "a: # why\n  b: 1\n"),
            ("a: {}\n", &["a", "b: c"], "1", "a:\n  'b: c': 1\n"),
            ("a: 'b: c'\n", &["a"], "'d: e'", "a: 'd: e'\n"),
            ("a: 1\r\nb: 2", &["c"], "3", "a: 1\r\nb: 2\r\nc: 3\r\n"),
        ] {
            assert_eq!(
                set(source, &path(segments), text).unwrap(),
                expected,
                "{source:?}"
            );
        }
        assert_eq!(
            insert("a: [] # why\n", &path(&["a"]), None, "b").unwrap(),
            "a: # why\n  - b\n"
        );
        assert_eq!(
            expand("a: 'x' # why\n", &path(&["a"]), "url").unwrap(),
            "a: # why\n  url: 'x'\n"
        );
        for edited in [
            insert("a:\n  - - b\n    - c\n", &path(&["a", "0"]), Some(0), "d"),
            remove("a:\n  - - b\n    - c\n", &path(&["a", "0", "0"])),
        ] {
            let error = edited.unwrap_err();
            assert!(error.message.contains("the line of its `-`"), "{error}");
        }
    }

    #[test]
    fn an_item_is_put_where_it_is_asked() {
        let rules = path(&["adblock", "rules"]);
        for (rules_written, index, expected) in [
            ("[\"||a^\"]", None, "\n    - '||a^'\n    - '||c^'"),
            (
                "['||a^', b]",
                Some(0),
                "\n    - '||c^'\n    - '||a^'\n    - b",
            ),
            ("'||a^'", None, "\n    - '||a^'\n    - '||c^'"),
            ("[]", None, "\n    - '||c^'"),
            ("", Some(0), "\n    - '||c^'"),
            (
                "\n    # ads\n    - '||a^'\n    # mine\n    - '||b^' # b",
                None,
                "\n    # ads\n    - '||a^'\n    # mine\n    - '||b^' # b\n    - '||c^'",
            ),
            (
                "\n    # ads\n    - '||a^'\n    # mine\n    - '||b^'",
                Some(1),
                "\n    # ads\n    - '||a^'\n    - '||c^'\n    # mine\n    - '||b^'",
            ),
        ] {
            let document = |rules: &str| {
                format!(
                    "adblock:\n  rules:{}{rules}\n  enabled: true\n",
                    match rules.starts_with(['\n', '#']) || rules.is_empty() {
                        true => "",
                        false => " ",
                    }
                )
            };
            assert_eq!(
                insert(&document(rules_written), &rules, index, "'||c^'").unwrap(),
                document(expected),
                "{rules_written:?} {index:?}"
            );
        }
        assert_eq!(
            insert("route: {}\n", &rules, None, "'||c^'").unwrap(),
            "route: {}\nadblock:\n  rules:\n    - '||c^'\n"
        );
        assert!(insert("adblock:\n  rules: [a]\n", &rules, Some(2), "b").is_err());
        assert!(insert("adblock:\n  rules:\n    a: 1\n", &rules, None, "b").is_err());
        assert!(insert("adblock:\n  rules: [a, # why\n    b]\n", &rules, None, "c").is_err());
        // Several lines, brought under the dash already or not.
        for item in [
            "match:\n  port: 1\nto: block",
            "match:\n    port: 1\n  to: block",
        ] {
            let edited = insert(SOURCE, &path(&["route", "rules"]), Some(0), item).unwrap();
            assert!(
                edited.contains("  rules:\n    - match:\n        port: 1\n      to: block\n    # first\n    - match:"),
                "{edited}"
            );
        }
    }

    #[test]
    fn a_key_or_an_item_is_removed_with_its_comment() {
        let source = "a:\n  # one\n  b: 1 # first\n  # two\n  c:\n    - d: 1\n      # of e\n      e: 2\n    - 'x'\nf: [1, 2]\ng: h\n";
        for (segments, expected) in [
            (
                &["a", "b"][..],
                source.replace("  # one\n  b: 1 # first\n", ""),
            ),
            (
                &["a", "c", "0", "d"],
                source.replace("d: 1\n      # of e", "# of e"),
            ),
            (
                &["a", "c", "0", "e"],
                source.replace("      # of e\n      e: 2\n", ""),
            ),
            (&["a", "c", "1"], source.replace("    - 'x'\n", "")),
            (&["f", "0"], source.replace("f: [1, 2]", "f:\n  - 2")),
            (&["g", "0"], source.replace("g: h", "g: []")),
            (&["g"], source.replace("g: h\n", "")),
        ] {
            assert_eq!(
                remove(source, &path(segments)).unwrap(),
                expected,
                "{segments:?}"
            );
        }
        let removed = |source: &str, segments: &[&str]| remove(source, &path(segments)).unwrap();
        assert_eq!(
            removed("a: # why\n  b: 1\nc: 2\n", &["a", "b"]),
            "a: {} # why\nc: 2\n"
        );
        assert_eq!(removed("a:\n  - 1\nc: 2\n", &["a", "0"]), "a: []\nc: 2\n");
        assert_eq!(
            removed("a:\n  - b: 1\n  - c\n", &["a", "0", "b"]),
            "a:\n  - {}\n  - c\n"
        );
        for missing in [&["z"][..], &["a", "z"], &["a", "c", "7"], &["g", "1"], &[]] {
            assert!(remove(source, &path(missing)).is_err(), "{missing:?}");
        }
    }

    #[test]
    fn a_value_is_written_to_read_back_the_same() {
        let value = ours_json::parse(
            br##"{"plain": "https://example.org/a?b=c", "variable": "${NAME}", "number": 12, "digits": "12", "word": "true", "empty": "", "none": null, "rule": "||x^$third-party", "hash": "a #b", "pair": "a: b", "dash": "- a", "quote": "it's", "lines": "a\nb\n", "space": " a", "true": false, "a: b": {}, "list": ["x", ["y", "z"], {"k": 1, "l": []}, null], "bell": "\u0007"}"##,
        )
        .unwrap()
        .value;
        let text = block(&value);
        let bare = |node: &Value| ours_json::to_string_pretty(node);
        assert_eq!(
            bare(&yaml::parse(&text).unwrap().value),
            bare(&value),
            "{text}"
        );
        assert!(
            text.starts_with("plain: https://example.org/a?b=c\nvariable: ${NAME}\nnumber: 12\ndigits: '12'\nword: 'true'\nempty: ''\nnone:\nrule: '||x^$third-party'\n"),
            "{text}"
        );
    }

    #[test]
    fn a_path_is_found_in_the_text() {
        let source = "# top\n\nadblock:\n  lists:\n    # the big one\n    a.b: https://x\n  rules:\n    - '||a^'\n    # second\n    - '||b^'\n";
        for (segments, expected) in [
            (&["adblock"][..], (3, 1)),
            (&["adblock", "lists", "a.b"], (6, 5)),
            (&["adblock", "rules", "1"], (10, 7)),
        ] {
            assert_eq!(
                position(source, &path(segments)).unwrap(),
                expected,
                "{segments:?}"
            );
        }
        assert!(position(source, &path(&["adblock", "lists", "a"])).is_err());
        assert!(position("a: [", &path(&["a"])).unwrap_err().span.is_some());
    }
}
