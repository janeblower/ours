use std::fmt;

use ours_json::Node;

/// A configuration error with the JSON path it occurred at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub path: String,
    /// Byte offset in the source document, when the value came from one.
    pub offset: Option<usize>,
    pub message: String,
}

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Error {
            path: String::new(),
            offset: None,
            message: message.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Clone, Debug)]
enum Segment {
    Key(String),
    Index(usize),
}

/// Decoding state: where in the document the decoder is and whether unknown fields are errors.
///
/// Go decides about unknown fields per `Unmarshal` call, not per document: a custom decoder that
/// calls the plain `json.Unmarshal` accepts unknown fields in everything below it.
#[derive(Clone, Debug)]
pub struct Cx {
    segments: Vec<Segment>,
    pub disallow_unknown: bool,
    /// Member names must match a field name exactly, not by Go's case folding.
    pub exact_names: bool,
}

impl Default for Cx {
    fn default() -> Self {
        Cx {
            segments: Vec::new(),
            disallow_unknown: true,
            exact_names: false,
        }
    }
}

impl Cx {
    pub fn new() -> Self {
        Cx::default()
    }

    pub fn path(&self) -> String {
        let mut path = String::new();
        for segment in &self.segments {
            match segment {
                Segment::Key(key) => {
                    if !path.is_empty() {
                        path.push('.');
                    }
                    path.push_str(key);
                }
                Segment::Index(index) => {
                    path.push('[');
                    path.push_str(&index.to_string());
                    path.push(']');
                }
            }
        }
        path
    }

    pub fn error(&self, node: &Node, message: impl fmt::Display) -> Error {
        let offset = (node.span != Default::default()).then_some(node.span.start);
        Error {
            path: self.path(),
            offset,
            message: message.to_string(),
        }
    }

    /// A member no field takes, placed at its key, with the closest of the `allowed` names.
    pub fn unknown_field(&self, member: &ours_json::Member, allowed: &[&str]) -> Error {
        let span = if member.key_span != Default::default() {
            member.key_span
        } else {
            member.value.span
        };
        let offset = (span != Default::default()).then_some(span.start);
        let path = if self.segments.is_empty() {
            member.key.clone()
        } else {
            format!("{}.{}", self.path(), member.key)
        };
        Error {
            path,
            offset,
            message: crate::suggest::unknown_field("", &member.key, allowed),
        }
    }

    /// `target` is the type as Go names it: `string`, `uint16`, `slice`, `struct`.
    pub fn type_error(&self, node: &Node, target: &str) -> Error {
        // `secret: 0011…` is a number to YAML; the fix is quotes, not another value.
        let hint = match (&node.value, target) {
            (ours_json::Value::Number(_), "string") => " (quote it to keep it text: \"…\")",
            _ => "",
        };
        self.error(
            node,
            format_args!(
                "expected {}, found {}{hint}",
                type_word(target),
                value_word(&node.value)
            ),
        )
    }

    pub fn with_key<R>(&mut self, key: &str, f: impl FnOnce(&mut Cx) -> R) -> R {
        self.segments.push(Segment::Key(key.to_string()));
        let result = f(self);
        self.segments.pop();
        result
    }

    pub fn with_index<R>(&mut self, index: usize, f: impl FnOnce(&mut Cx) -> R) -> R {
        self.segments.push(Segment::Index(index));
        let result = f(self);
        self.segments.pop();
        result
    }

    /// Runs `f` as a separate Go `Unmarshal` call with its own unknown-field policy.
    pub fn with_disallow<R>(&mut self, disallow: bool, f: impl FnOnce(&mut Cx) -> R) -> R {
        let saved = self.disallow_unknown;
        self.disallow_unknown = disallow;
        let result = f(self);
        self.disallow_unknown = saved;
        result
    }
}

/// A Go type in words.
fn type_word(go: &str) -> &str {
    match go {
        "bool" => "a boolean",
        "string" => "a string",
        "slice" | "[]uint8" => "a list",
        "map" | "struct" | "object" => "a mapping",
        "string or object" => "a string or a mapping",
        integer if integer.starts_with("int") || integer.starts_with("uint") => "an integer",
        other => other,
    }
}

/// The kind of a written value in words.
pub fn value_word(value: &ours_json::Value) -> &'static str {
    match value {
        ours_json::Value::Null => "an empty value",
        ours_json::Value::Bool(_) => "a boolean",
        ours_json::Value::Number(_) => "a number",
        ours_json::Value::String(_) => "a string",
        ours_json::Value::Array(_) => "a list",
        ours_json::Value::Object(_) => "a mapping",
    }
}
