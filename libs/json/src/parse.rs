use std::fmt;

use crate::{Member, Node, Number, Span, Value};

// Go allows 10000 levels; every consumer of the tree recurses, so a document that deep
// would overflow a thread stack here. Real configurations stay within a few dozen.
pub const MAX_DEPTH: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub offset: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ParseError {}

/// Parses one JSON document.
pub fn parse(input: &[u8]) -> Result<Node, ParseError> {
    let mut parser = Parser {
        input,
        pos: 0,
        depth: 0,
    };
    parser.skip_trivia(false)?;
    let node = parser.value()?;
    parser.skip_trivia(true)?;
    if parser.pos < input.len() {
        return Err(parser.error_at_current("after top-level value"));
    }
    Ok(node)
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn error(&self, offset: usize, message: impl Into<String>) -> ParseError {
        ParseError {
            offset,
            message: message.into(),
        }
    }

    fn error_at_current(&self, context: &str) -> ParseError {
        match self.peek() {
            Some(c) => self.error(
                self.pos,
                format!("invalid character {} {}", quote_char(c), context),
            ),
            None => self.error(self.pos, "unexpected end of JSON input"),
        }
    }

    // Skips whitespace and comments. Go strips comments before scanning, and an unclosed `/*`
    // fails there wherever it is; a lone `/` at the end is left to the scanner, which has
    // already ended past the top-level value and accepts it.
    fn skip_trivia(&mut self, after_top: bool) -> Result<(), ParseError> {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r' | b'\n') => self.pos += 1,
                Some(b'#') => self.skip_line_comment(),
                Some(b'/') => match self.input.get(self.pos + 1) {
                    Some(b'/') => self.skip_line_comment(),
                    Some(b'*') => {
                        let start = self.pos;
                        self.pos += 2;
                        loop {
                            match self.peek() {
                                Some(b'*') if self.input.get(self.pos + 1) == Some(&b'/') => {
                                    self.pos += 2;
                                    break;
                                }
                                Some(_) => self.pos += 1,
                                None => {
                                    return Err(self.error(start, "unexpected end of JSON comment"));
                                }
                            }
                        }
                    }
                    Some(&c) => {
                        return Err(self.error(
                            self.pos + 1,
                            format!(
                                "invalid character {} looking for beginning of comment",
                                quote_char(c)
                            ),
                        ));
                    }
                    None if after_top => {
                        self.pos += 1;
                        return Ok(());
                    }
                    None => return Err(self.error(self.pos + 1, "unexpected end of JSON input")),
                },
                _ => return Ok(()),
            }
        }
    }

    fn skip_line_comment(&mut self) {
        while let Some(c) = self.peek() {
            self.pos += 1;
            if c == b'\n' || c == b'\r' {
                break;
            }
        }
    }

    fn value(&mut self) -> Result<Node, ParseError> {
        let start = self.pos;
        let value = match self.peek() {
            Some(b'{') => self.object()?,
            Some(b'[') => self.array()?,
            Some(b'"') => Value::String(self.string()?),
            Some(b't') => self.literal(b"true", Value::Bool(true))?,
            Some(b'f') => self.literal(b"false", Value::Bool(false))?,
            Some(b'n') => self.literal(b"null", Value::Null)?,
            Some(b'-' | b'0'..=b'9') => Value::Number(self.number()?),
            _ => return Err(self.error_at_current("looking for beginning of value")),
        };
        Ok(Node {
            value,
            span: Span::new(start, self.pos),
        })
    }

    fn enter(&mut self) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.error(self.pos, "exceeded max depth"));
        }
        Ok(())
    }

    fn object(&mut self) -> Result<Value, ParseError> {
        self.enter()?;
        self.pos += 1;
        let mut members = Vec::new();
        loop {
            self.skip_trivia(false)?;
            match self.peek() {
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                Some(b'"') => {}
                _ => {
                    return Err(self.error_at_current("looking for beginning of object key string"));
                }
            }
            let key_start = self.pos;
            let key = self.string()?;
            let key_span = Span::new(key_start, self.pos);
            self.skip_trivia(false)?;
            if self.peek() != Some(b':') {
                return Err(self.error_at_current("after object key"));
            }
            self.pos += 1;
            self.skip_trivia(false)?;
            let value = self.value()?;
            members.push(Member {
                key,
                key_span,
                value,
            });
            self.skip_trivia(false)?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.error_at_current("after object key:value pair")),
            }
        }
        self.depth -= 1;
        Ok(Value::Object(members))
    }

    fn array(&mut self) -> Result<Value, ParseError> {
        self.enter()?;
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_trivia(false)?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            items.push(self.value()?);
            self.skip_trivia(false)?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.error_at_current("after array element")),
            }
        }
        self.depth -= 1;
        Ok(Value::Array(items))
    }

    fn literal(&mut self, text: &[u8], value: Value) -> Result<Value, ParseError> {
        for (i, &expected) in text.iter().enumerate() {
            match self.input.get(self.pos + i) {
                Some(&c) if c == expected => {}
                Some(&c) => {
                    return Err(self.error(
                        self.pos + i,
                        format!(
                            "invalid character {} in literal {} (expecting {})",
                            quote_char(c),
                            String::from_utf8_lossy(text),
                            quote_char(expected)
                        ),
                    ));
                }
                None => return Err(self.error(self.pos + i, "unexpected end of JSON input")),
            }
        }
        self.pos += text.len();
        Ok(value)
    }

    fn number(&mut self) -> Result<Number, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => self.skip_digits(),
            _ => return Err(self.error_at_current("in numeric literal")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error_at_current("after decimal point in numeric literal"));
            }
            self.skip_digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error_at_current("in exponent of numeric literal"));
            }
            self.skip_digits();
        }
        // The literal is ASCII by construction.
        let literal = String::from_utf8_lossy(&self.input[start..self.pos]);
        Ok(Number::from_literal(literal))
    }

    fn skip_digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
    }

    fn string(&mut self) -> Result<String, ParseError> {
        self.pos += 1;
        let mut out = String::new();
        let mut run = self.pos;
        loop {
            match self.peek() {
                None => return Err(self.error(self.pos, "unexpected end of JSON input")),
                Some(b'"') => {
                    push_lossy(&mut out, &self.input[run..self.pos]);
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    push_lossy(&mut out, &self.input[run..self.pos]);
                    self.escape(&mut out)?;
                    run = self.pos;
                }
                Some(c) if c < 0x20 => {
                    return Err(self.error(
                        self.pos,
                        format!("invalid character {} in string literal", quote_char(c)),
                    ));
                }
                Some(_) => self.pos += 1,
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), ParseError> {
        self.pos += 1;
        let c = match self.peek() {
            Some(c) => c,
            None => return Err(self.error(self.pos, "unexpected end of JSON input")),
        };
        self.pos += 1;
        let decoded = match c {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.hex4()?;
                if (0xD800..0xE000).contains(&first) {
                    // Go keeps a valid surrogate pair and turns anything else into U+FFFD,
                    // leaving a following escape to be decoded on its own.
                    let pair = self.peek_low_surrogate();
                    match pair {
                        Some(low) if first < 0xDC00 => {
                            self.pos += 6;
                            let code = 0x10000 + ((first - 0xD800) << 10) + (low - 0xDC00);
                            char::from_u32(code).unwrap_or('\u{FFFD}')
                        }
                        _ => '\u{FFFD}',
                    }
                } else {
                    char::from_u32(first).unwrap_or('\u{FFFD}')
                }
            }
            _ => {
                return Err(self.error(
                    self.pos - 1,
                    format!("invalid character {} in string escape code", quote_char(c)),
                ));
            }
        };
        out.push(decoded);
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        let mut value = 0;
        for _ in 0..4 {
            let digit = match self.peek() {
                Some(c @ b'0'..=b'9') => c - b'0',
                Some(c @ b'a'..=b'f') => c - b'a' + 10,
                Some(c @ b'A'..=b'F') => c - b'A' + 10,
                Some(c) => {
                    return Err(self.error(
                        self.pos,
                        format!(
                            "invalid character {} in \\u hexadecimal character escape",
                            quote_char(c)
                        ),
                    ));
                }
                None => return Err(self.error(self.pos, "unexpected end of JSON input")),
            };
            value = value * 16 + u32::from(digit);
            self.pos += 1;
        }
        Ok(value)
    }

    fn peek_low_surrogate(&self) -> Option<u32> {
        let rest = self.input.get(self.pos..self.pos + 6)?;
        if rest[0] != b'\\' || rest[1] != b'u' {
            return None;
        }
        let text = std::str::from_utf8(&rest[2..]).ok()?;
        let value = u32::from_str_radix(text, 16).ok()?;
        (0xDC00..0xE000).contains(&value).then_some(value)
    }
}

// Go replaces every byte of an invalid UTF-8 sequence with U+FFFD.
fn push_lossy(out: &mut String, bytes: &[u8]) {
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        for _ in chunk.invalid() {
            out.push('\u{FFFD}');
        }
    }
}

fn quote_char(c: u8) -> String {
    match c {
        b'\'' => "'\\''".to_string(),
        b'"' => "'\"'".to_string(),
        0x20..=0x7e => format!("'{}'", c as char),
        _ => format!("'\\x{c:02x}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(input: &str) -> Value {
        parse(input.as_bytes())
            .unwrap_or_else(|e| panic!("{input:?}: {e}"))
            .value
    }

    fn err(input: &str) {
        assert!(
            parse(input.as_bytes()).is_err(),
            "{input:?} must be rejected"
        );
    }

    fn string(value: Value) -> String {
        match value {
            Value::String(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }

    #[test]
    fn comments_and_trailing_commas() {
        let value = ok("// a\n{ # b\n \"a\": [1, 2, /* c */ ], \"b\": {\"c\": true,}, } // end");
        let Value::Object(members) = value else {
            panic!()
        };
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].key, "a");
        assert!(matches!(&members[0].value.value, Value::Array(items) if items.len() == 2));
        err("{} /* cut off");
        ok("{} #");
        ok("{} /");
        ok("[]");
        ok("[1,]");
    }

    #[test]
    fn rejected_syntax() {
        err("");
        err("{,}");
        err("[,]");
        err("[1,,]");
        err("{\"a\":1,,}");
        err("{\"a\" 1}");
        err("{a:1}");
        err("/* x */");
        err("{/* x");
        err("{} x");
        err("{}{}");
        err("01");
        err("1.");
        err("1e");
        err("+1");
        err("-");
        err("tru");
        err("\"a\nb\"");
        err("\"\\x\"");
        err("\"\\u12\"");
        err("{/ x}");
        err("\u{feff}{}");
        err("'a'");
    }

    #[test]
    fn numbers_keep_literal() {
        for literal in ["0", "-0", "12", "1.50", "1e3", "-2.5E-3"] {
            let Value::Number(n) = ok(literal) else {
                panic!()
            };
            assert_eq!(n.as_str(), literal);
        }
    }

    #[test]
    fn strings_decode_like_go() {
        assert_eq!(
            string(ok(r#""a\"\\\/\b\f\n\r\t""#)),
            "a\"\\/\u{8}\u{c}\n\r\t"
        );
        assert_eq!(string(ok(r#""\u00e9\ud83d\ude00""#)), "é😀");
        assert_eq!(string(ok(r#""\ud83d""#)), "\u{FFFD}");
        assert_eq!(string(ok(r#""\ud83dx""#)), "\u{FFFD}x");
        assert_eq!(string(ok(r#""\ude00\ud83d\ude00""#)), "\u{FFFD}😀");
        assert_eq!(string(ok(r#""\ud83d\u0041""#)), "\u{FFFD}A");
        let invalid = parse(b"\"a\xff\xe2\x82b\"").unwrap().value;
        assert_eq!(string(invalid), "a\u{FFFD}\u{FFFD}\u{FFFD}b");
    }

    #[test]
    fn spans_and_positions() {
        let source = b"{\n  \"a\": [true]\n}";
        let node = parse(source).unwrap();
        let Value::Object(members) = node.value else {
            panic!()
        };
        assert_eq!(members[0].key_span.line_column(source), (2, 3));
        assert_eq!(members[0].value.span, Span::new(9, 15));
        assert_eq!(members[0].value.span.line_column(source), (2, 8));
    }

    /// Worded and placed as Go's scanner reports them.
    #[test]
    fn errors_say_what_and_where() {
        for (source, offset, message) in [
            ("[1 2]", 3, "invalid character '2' after array element"),
            ("{\"a\" 1}", 5, "invalid character '1' after object key"),
            (
                "{\"a\": 1 \"b\"}",
                8,
                "invalid character '\"' after object key:value pair",
            ),
            ("{} x", 3, "invalid character 'x' after top-level value"),
            (
                "tru]",
                3,
                "invalid character ']' in literal true (expecting 'e')",
            ),
            (
                "{\"a\":}",
                5,
                "invalid character '}' looking for beginning of value",
            ),
            ("[1,", 3, "unexpected end of JSON input"),
        ] {
            let error = parse(source.as_bytes()).unwrap_err();
            assert_eq!((error.offset, &error.message[..]), (offset, message));
        }
    }

    #[test]
    fn depth_limit() {
        let deep = "[".repeat(MAX_DEPTH + 1) + &"]".repeat(MAX_DEPTH + 1);
        err(&deep);
        let fine = "[".repeat(MAX_DEPTH) + &"]".repeat(MAX_DEPTH);
        ok(&fine);
    }
}
