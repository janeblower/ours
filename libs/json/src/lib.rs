//! JSON as sing-box reads and writes it.
//!
//! The reader accepts what the sing-box scanner accepts: `//`, `#` and `/* */` comments and
//! trailing commas in objects and arrays. Every value keeps the byte span it was read from, so
//! configuration errors can point at a line and column.
//!
//! The writer produces the same text as Go's `encoding/json` encoder with a two-space indent.

mod parse;
mod write;

pub use parse::{ParseError, parse};
pub use write::{to_string_pretty, write_compact, write_pretty};

/// A byte range of the source document.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Self {
        Span { start, end }
    }

    /// Returns the 1-based line and column of the span start, counting columns in characters.
    pub fn line_column(&self, source: &[u8]) -> (usize, usize) {
        let prefix = &source[..self.start.min(source.len())];
        let line_start = prefix
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1);
        let line = prefix.iter().filter(|&&b| b == b'\n').count() + 1;
        let column = String::from_utf8_lossy(&prefix[line_start..])
            .chars()
            .count()
            + 1;
        (line, column)
    }
}

/// A JSON number, kept as its literal text: Go decodes integers from the text itself, so
/// `1.0` is not an integer and `1e2` is not either.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Number(Box<str>);

impl Number {
    /// Wraps a literal the caller guarantees to be a valid JSON number.
    pub fn from_literal(literal: impl Into<Box<str>>) -> Self {
        Number(literal.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<i64> for Number {
    fn from(value: i64) -> Self {
        Number(value.to_string().into())
    }
}

impl From<u64> for Number {
    fn from(value: u64) -> Self {
        Number(value.to_string().into())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Node>),
    Object(Vec<Member>),
}

impl Value {
    /// The name Go uses for the JSON kind in type errors.
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }
}

/// A value and the span it was read from; built values carry an empty span.
#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub value: Value,
    pub span: Span,
}

impl Node {
    pub fn new(value: Value) -> Self {
        Node {
            value,
            span: Span::default(),
        }
    }
}

impl From<Value> for Node {
    fn from(value: Value) -> Self {
        Node::new(value)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    pub key: String,
    pub key_span: Span,
    pub value: Node,
}

impl Member {
    pub fn new(key: impl Into<String>, value: impl Into<Node>) -> Self {
        Member {
            key: key.into(),
            key_span: Span::default(),
            value: value.into(),
        }
    }
}
