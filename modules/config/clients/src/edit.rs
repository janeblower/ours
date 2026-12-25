//! Edits of the YAML clients are written in: a list of them, one of its items, a key of a block.
//! Only what an edit names changes, the rest of the text stays as written.

use ours_json::Value;
use ours_native_config::{Error, Segment, fragment, remove_item, replace};

/// A list of clients in the YAML: the `peers` of an endpoint, the `users` of an inbound.
pub struct Clients {
    /// How errors name what has the list.
    owner: String,
    path: Vec<Segment>,
}

pub fn path(keys: &[&str]) -> Vec<Segment> {
    keys.iter().map(|key| Segment::key(key)).collect()
}

impl Clients {
    pub fn peers(tag: &str) -> Clients {
        Clients {
            owner: format!("endpoint `{tag}`"),
            path: path(&["endpoints", tag, "wireguard", "peers"]),
        }
    }

    pub fn users(tag: &str, kind: &str) -> Clients {
        Clients {
            owner: format!("inbound `{tag}`"),
            path: path(&["inbounds", tag, kind, "users"]),
        }
    }

    fn list(&self) -> &'static str {
        match self.path[0] == Segment::key("endpoints") {
            true => "peers",
            false => "users",
        }
    }

    fn refuse(&self, error: Error) -> String {
        format!(
            "{}: the {} cannot be edited in the YAML ({}); write them as a block list",
            self.owner,
            self.list(),
            error.message
        )
    }

    fn inline(&self) -> String {
        format!(
            "{}: its {} are written inline; write them as a block list to edit clients here",
            self.owner,
            self.list()
        )
    }

    /// `source` with `item`, a block starting with `- `, at the end of the list.
    pub fn add(&self, source: &str, item: &str) -> Result<String, String> {
        if let Ok(list) = fragment(source, &self.path) {
            let list = list.trim_end();
            let bare = list
                .split_once(" #")
                .map_or(list, |(list, _)| list)
                .trim_end();
            let text = match bare {
                "" | "[]" => item.to_string(),
                bare if bare.starts_with('-') => format!("{list}\n{item}"),
                _ => return Err(self.inline()),
            };
            return replace(source, &self.path, &text).map_err(|error| self.refuse(error));
        }
        let block = &self.path[..3];
        let current = fragment(source, block).map_err(|error| self.refuse(error))?;
        if current.trim_start().starts_with('{') {
            return Err(self.inline());
        }
        let indented = item.replace('\n', "\n  ");
        let text = format!("{}\n{}:\n  {indented}", current.trim_end(), self.list());
        replace(source, block, &text).map_err(|error| self.refuse(error))
    }

    /// `source` without item `index` of the `count` the list has.
    pub fn remove(&self, source: &str, index: usize, count: usize) -> Result<String, String> {
        let list = fragment(source, &self.path).map_err(|error| self.refuse(error))?;
        match count == 1 && list.starts_with('[') {
            true => replace(source, &self.path, "[]"),
            false => remove_item(source, &self.path, index),
        }
        .map_err(|error| self.refuse(error))
    }

    /// `source` with `key` of item `index` written as `value`, or taken out.
    pub fn set(
        &self,
        source: &str,
        index: usize,
        key: &str,
        value: Option<&str>,
    ) -> Result<String, String> {
        let list = fragment(source, &self.path).map_err(|error| self.refuse(error))?;
        if !list.starts_with('-') {
            return Err(self.inline());
        }
        let mut item = self.path.clone();
        item.push(Segment::Index(index));
        let edited = || {
            let written = fragment(source, &item)?;
            if !written.starts_with('{') {
                return set(source, &item, key, value);
            }
            set(
                &replace(source, &item, &block(&written)?)?,
                &item,
                key,
                value,
            )
        };
        edited().map_err(|error| self.refuse(error))
    }
}

/// `source` with `key` of the block at `path` written as `value`, or taken out.
pub fn set(
    source: &str,
    path: &[Segment],
    key: &str,
    value: Option<&str>,
) -> Result<String, Error> {
    let member = [path, &[Segment::key(key)]].concat();
    let text = match value {
        Some(value) => {
            if let Ok(edited) = replace(source, &member, value) {
                return Ok(edited);
            }
            let text = fragment(source, path)?;
            if text.starts_with('{') {
                return Err(Error::new("it is written inline"));
            }
            format!("{}\n{key}: {value}", text.trim_end())
        }
        None if fragment(source, &member).is_err() => return Ok(source.to_string()),
        None => without(&fragment(source, path)?, key)?,
    };
    replace(source, path, &text)
}

/// The block `text` without its member `key`; the comments around it stay.
fn without(text: &str, key: &str) -> Result<String, Error> {
    if text.starts_with('{') {
        return Err(Error::new("it is written inline"));
    }
    let mut inside = false;
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| {
            // A list may stand at the column of its key.
            if !line.is_empty() && !line.starts_with([' ', '-']) {
                inside = line.split_once(':').is_some_and(|(written, _)| {
                    written.trim_end().trim_matches(['"', '\'']) == key
                });
            }
            !inside
        })
        .collect();
    Ok(kept.join("\n"))
}

/// The one-line mapping `text`, `{name: a, uuid: b}  # comment`, as a block.
fn block(text: &str) -> Result<String, Error> {
    let node = ours_yaml::parse(text)?;
    let (Value::Object(members), false) = (&node.value, text.contains('\n')) else {
        return Err(Error::new("an item is written inline over several lines"));
    };
    let mut end = 0;
    let mut lines = Vec::new();
    for member in members {
        let (key, value) = (member.key_span, member.value.span);
        lines.push(match member.value.value {
            Value::Null => format!("{}:", &text[key.start..key.end]),
            _ => format!(
                "{}: {}",
                &text[key.start..key.end],
                &text[value.start..value.end]
            ),
        });
        end = key.end.max(value.end);
    }
    // What follows the bracket is a comment.
    if let (Some(first), Some((_, comment))) = (lines.first_mut(), text[end..].split_once('}')) {
        first.push_str(comment.trim_end());
    }
    Ok(lines.join("\n"))
}

/// Text as a YAML scalar, always quoted: plain, `true`, `null` or `0x1F` would not read back as
/// a string.
pub fn scalar(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_of_an_item_is_written_and_taken_out() {
        let users = Clients::users("in", "vless");
        let around = |items: &str| {
            format!("# mine\ninbounds:\n  in:\n    vless:\n      users:\n{items}      listen: :1\n")
        };
        let block = around(
            "        - name: a  # first\n          uuid: ${ID}\n        # second\n        - uuid: x\n          name: b\n",
        );
        let off = users.set(&block, 0, "enabled", Some("false")).unwrap();
        assert_eq!(
            off,
            around(
                "        - name: a  # first\n          uuid: ${ID}\n          enabled: false\n        # second\n        - uuid: x\n          name: b\n"
            )
        );
        assert_eq!(users.set(&off, 0, "enabled", None).unwrap(), block);
        assert_eq!(
            users.set(&block, 0, "enabled", None).unwrap(),
            block,
            "there is nothing to take out"
        );
        assert_eq!(
            users.set(&off, 0, "enabled", Some("true")).unwrap(),
            off.replace("enabled: false", "enabled: true")
        );

        let flow = around(
            "        - {name: \"a, b\", uuid: \"${ID}\", flow: }  # first\n        - {uuid: x, name: b}\n",
        );
        assert_eq!(
            users.set(&flow, 0, "uuid", Some("new")).unwrap(),
            around(
                "        - name: \"a, b\"  # first\n          uuid: new\n          flow:\n        - {uuid: x, name: b}\n"
            )
        );
        for refused in [
            around("        - {uuid: x,\n           name: b}\n"),
            around("").replace("users:", "users: [{uuid: x, name: b}]"),
        ] {
            let error = users
                .set(&refused, 0, "enabled", Some("false"))
                .unwrap_err();
            assert!(error.contains("block list"), "{error}");
        }
    }

    #[test]
    fn a_list_is_taken_out_with_its_items() {
        let source = "a:\n  b:\n    x: 1\n    dns:\n    - 10.0.0.1\n    # of y\n    y: 2\n";
        assert_eq!(
            set(source, &path(&["a", "b"]), "dns", None).unwrap(),
            "a:\n  b:\n    x: 1\n    # of y\n    y: 2\n"
        );
    }
}
