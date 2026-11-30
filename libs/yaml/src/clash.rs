//! YAML as Clash configurations are written: anchors, aliases and merge keys allowed, tags
//! ignored, the first document read.

use std::borrow::Cow;
use std::collections::HashMap;

use ours_json::{Member, Node, Number, Value};
use saphyr_parser::{Event, Parser, ScalarStyle, StrInput};

use crate::MAX_DEPTH;

/// How much a document may build, in rough bytes: every alias copies its anchor's value, so a
/// few lines of aliases of aliases would otherwise grow without bound.
const MAX_SIZE: usize = 128 << 20;
const NODE_SIZE: usize = 64;

/// The first document of `source`; `null` when there is none.
pub fn parse(source: &str) -> Result<Value, String> {
    let mut reader = Reader {
        events: Parser::new_from_str(source),
        anchors: HashMap::new(),
        size: 0,
        depth: 0,
    };
    loop {
        match reader.next()? {
            Event::StreamEnd => return Ok(Value::Null),
            Event::DocumentStart(_) => break,
            _ => {}
        }
    }
    match reader.next()? {
        Event::DocumentEnd => Ok(Value::Null),
        event => reader.value(event),
    }
}

struct Reader<'a> {
    events: Parser<'a, StrInput<'a>>,
    /// Each anchor's value and the size it took to build.
    anchors: HashMap<usize, (Value, usize)>,
    size: usize,
    depth: usize,
}

impl<'a> Reader<'a> {
    fn next(&mut self) -> Result<Event<'a>, String> {
        match self.events.next() {
            Some(Ok((event, _))) => Ok(event),
            Some(Err(error)) => Err(format!("line {}: {}", error.marker().line(), error.info())),
            None => Err("unexpected end of the YAML stream".to_string()),
        }
    }

    fn grow(&mut self, size: usize) -> Result<(), String> {
        self.size = self.size.saturating_add(size);
        if self.size > MAX_SIZE {
            return Err("the document is too large".to_string());
        }
        Ok(())
    }

    fn anchor(&mut self, anchor: usize, start: usize, value: Value) -> Value {
        if anchor != 0 {
            self.anchors
                .insert(anchor, (value.clone(), self.size - start));
        }
        value
    }

    fn value(&mut self, event: Event<'a>) -> Result<Value, String> {
        let start = self.size;
        match event {
            Event::Alias(anchor) => {
                let Some((value, size)) = self.anchors.get(&anchor) else {
                    return Err("an alias of an unknown anchor".to_string());
                };
                let (value, size) = (value.clone(), *size);
                self.grow(size)?;
                Ok(value)
            }
            Event::Scalar(text, style, anchor, _) => {
                self.grow(NODE_SIZE + text.len())?;
                let value = scalar(text, style);
                Ok(self.anchor(anchor, start, value))
            }
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                self.grow(NODE_SIZE)?;
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    return Err("the document is nested too deep".to_string());
                }
                let value = self.collection(event, start);
                self.depth -= 1;
                value
            }
            _ => Err("unexpected YAML event".to_string()),
        }
    }

    fn collection(&mut self, event: Event<'a>, start: usize) -> Result<Value, String> {
        match event {
            Event::SequenceStart(anchor, _) => {
                let mut items = Vec::new();
                loop {
                    match self.next()? {
                        Event::SequenceEnd => break,
                        event => items.push(Node::new(self.value(event)?)),
                    }
                }
                Ok(self.anchor(anchor, start, Value::Array(items)))
            }
            Event::MappingStart(anchor, _) => {
                let mut members: Vec<Member> = Vec::new();
                let mut merged: Vec<Member> = Vec::new();
                loop {
                    let key = match self.next()? {
                        Event::MappingEnd => break,
                        event => match self.value(event)? {
                            Value::String(key) => key,
                            Value::Number(number) => number.as_str().to_string(),
                            Value::Bool(flag) => flag.to_string(),
                            Value::Null => String::new(),
                            _ => return Err("a key must be a scalar".to_string()),
                        },
                    };
                    let event = self.next()?;
                    let value = self.value(event)?;
                    if key == "<<" {
                        let sources = match value {
                            Value::Array(items) => {
                                items.into_iter().map(|item| item.value).collect()
                            }
                            other => vec![other],
                        };
                        for source in sources {
                            let Value::Object(source) = source else {
                                return Err("a merge key takes mappings".to_string());
                            };
                            for member in source {
                                if !merged.iter().any(|existing| existing.key == member.key) {
                                    merged.push(member);
                                }
                            }
                        }
                        continue;
                    }
                    members.retain(|member| member.key != key);
                    members.push(Member::new(key, value));
                }
                // Keys written in the mapping win over merged ones.
                for member in merged {
                    if !members.iter().any(|existing| existing.key == member.key) {
                        members.push(member);
                    }
                }
                Ok(self.anchor(anchor, start, Value::Object(members)))
            }
            _ => Err("unexpected YAML event".to_string()),
        }
    }
}

/// A scalar by the YAML 1.2 core schema; only plain scalars are typed.
fn scalar(text: Cow<'_, str>, style: ScalarStyle) -> Value {
    if style != ScalarStyle::Plain {
        return Value::String(text.into_owned());
    }
    match text.as_ref() {
        "" | "~" | "null" | "Null" | "NULL" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        plain if is_integer(plain) => {
            Value::Number(Number::from_literal(plain.trim_start_matches('+')))
        }
        _ => Value::String(text.into_owned()),
    }
}

fn is_integer(text: &str) -> bool {
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchors_aliases_and_merge_keys() {
        let value = parse("base: &base\n  a: 1\n  b: x\nderived:\n  <<: *base\n  b: y\ncopy: *base\nport: \"443\"\nempty:\n").unwrap();
        let text = ours_json::to_string_pretty(&value)
            .split_whitespace()
            .collect::<String>();
        assert_eq!(
            text,
            r#"{"base":{"a":1,"b":"x"},"derived":{"b":"y","a":1},"copy":{"a":1,"b":"x"},"port":"443","empty":null}"#
        );
    }

    #[test]
    fn broken_yaml_says_where() {
        assert!(parse("a: [1\n").unwrap_err().starts_with("line "));
    }

    #[test]
    fn aliases_that_multiply_are_refused() {
        let mut source = "a0: &a0 [x, x, x, x, x, x, x, x, x]\n".to_string();
        for level in 1..8 {
            let previous = format!("*a{}", level - 1);
            source += &format!(
                "a{level}: &a{level} [{}]\n",
                [previous.as_str(); 9].join(", ")
            );
        }
        assert!(parse(&source).unwrap_err().contains("too large"));
    }

    #[test]
    fn nesting_too_deep_is_refused() {
        let deep = "- ".repeat(100_000) + "x";
        assert!(parse(&deep).unwrap_err().contains("deep"));
        let fine = "- ".repeat(MAX_DEPTH) + "x";
        assert!(parse(&fine).is_ok());
    }
}
