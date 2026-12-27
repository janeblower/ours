//! YAML 1.2 text to a value tree with byte spans, restricted to what the native schema allows;
//! Clash configurations are read by [`clash`].

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

use ours_json::{Member, Node, Number, Span, Value};
use saphyr_parser::{Event, Parser, ScalarStyle, Span as YamlSpan, StrInput};

/// Why a document was refused, and where; also what a reader of the tree refuses it with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// Where in the source, when known.
    pub span: Option<Span>,
    /// The earlier occurrence, for a repeated key or name.
    pub first: Option<Span>,
    pub message: String,
}

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Error {
            span: None,
            first: None,
            message: message.into(),
        }
    }

    pub fn at_span(span: Span, message: impl Into<String>) -> Self {
        Error {
            span: Some(span),
            first: None,
            message: message.into(),
        }
    }

    /// The same error, naming where the repeated thing first was.
    pub fn first_at(mut self, span: Span) -> Self {
        self.first = Some(span);
        self
    }

    /// The message prefixed by `line:column` in `source`.
    pub fn located(&self, source: &[u8]) -> String {
        let mut text = match self.span {
            Some(span) => {
                let (line, column) = span.line_column(source);
                format!("{line}:{column}: {}", self.message)
            }
            None => self.message.clone(),
        };
        if let Some(first) = self.first {
            let (line, column) = first.line_column(source);
            text.push_str(&format!(" (first at {line}:{column})"));
        }
        text
    }
}

impl Error {
    /// [`located`](Self::located) followed by the source line of the error with the span underlined.
    pub fn rendered(&self, source: &[u8]) -> String {
        let mut text = self.located(source);
        let Some(span) = self.span else {
            return text;
        };
        let (line, column) = span.line_column(source);
        let source = String::from_utf8_lossy(source);
        let Some(row) = source.lines().nth(line - 1) else {
            return text;
        };
        let width = source
            .get(span.start..span.end)
            .and_then(|covered| covered.lines().next())
            .map_or(1, |first| first.chars().count().max(1));
        let number = line.to_string();
        let pad = " ".repeat(number.len());
        // Tabs stay tabs so the carets line up under the text in any tab width.
        let lead: String = row
            .chars()
            .take(column - 1)
            .map(|c| if c == '\t' { '\t' } else { ' ' })
            .collect();
        text.push_str(&format!(
            "\n{pad} |\n{number} | {row}\n{pad} | {lead}{}",
            "^".repeat(width)
        ));
        text
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

pub mod clash;

/// Deeper than any configuration, and shallow enough for a 2 MiB thread stack in a debug build:
/// reading recurses once per level, and so does whatever takes the tree.
const MAX_DEPTH: usize = 128;

/// Up to this many keys a mapping is searched for a repeated one as it is: a table of its keys
/// would copy each of them.
const SCANNED_KEYS: usize = 32;

/// Parses one YAML document. An empty document is `null`.
pub fn parse(source: &str) -> Result<Node, Error> {
    let offsets = CharOffsets::new(source);
    let mut reader = Reader {
        events: Parser::new_from_str(source),
        offsets: &offsets,
        source,
        depth: 0,
    };
    loop {
        let (event, span) = reader.next()?;
        match event {
            Event::StreamStart => {}
            Event::StreamEnd => return Ok(Node::new(Value::Null)),
            Event::DocumentStart(_) => break,
            _ => return Err(reader.error(span, "expected a document")),
        }
    }
    let (event, span) = reader.next()?;
    let node = match event {
        Event::DocumentEnd => Node::new(Value::Null),
        event => {
            let node = reader.node(event, span)?;
            match reader.next()? {
                (Event::DocumentEnd, _) => {}
                (_, span) => return Err(reader.error(span, "expected the end of the document")),
            }
            node
        }
    };
    match reader.next()? {
        (Event::StreamEnd, _) => Ok(node),
        (_, span) => Err(reader.error(span, "a configuration is one YAML document")),
    }
}

/// A syntax error of the parser told by what is open where it stopped: the parser reports where it
/// gave up, often the next line, in its own terms (`invalid indentation in flow construct`).
fn syntax(source: &str, offset: usize, info: &str) -> Error {
    let open = Open::before(source, offset);
    // The parser stops at the quote itself when the scalar it opens runs into a dedent.
    let at_quote = source[offset.min(source.len())..]
        .chars()
        .next()
        .filter(|c| info.contains("quoted scalar") && matches!(c, '"' | '\''))
        .map(|c| (c, offset));
    if let Some((quote, at)) = open.quote.or(at_quote) {
        return Error::at_span(Span::new(at, at), format!("unclosed quote `{quote}`"));
    }
    if (info.contains("flow") || info.contains("did not find expected ',' or"))
        && let Some(&(bracket, at)) = open.brackets.last()
    {
        let close = if bracket == '{' { '}' } else { ']' };
        return Error::at_span(
            Span::new(at, at),
            format!("unclosed `{bracket}`: no `{close}` closes it"),
        );
    }
    if info.contains("did not find expected node content") {
        let message = if open.brackets.is_empty() {
            "expected a value"
        } else {
            "expected a value: an empty item, or a doubled `,`?"
        };
        return Error::at_span(Span::new(offset, offset), message);
    }
    Error::at_span(Span::new(offset, offset), info.to_string())
}

/// What is open at an offset of the source: a quoted scalar, flow collections.
struct Open {
    quote: Option<(char, usize)>,
    brackets: Vec<(char, usize)>,
}

impl Open {
    fn before(source: &str, offset: usize) -> Open {
        let mut open = Open {
            quote: None,
            brackets: Vec::new(),
        };
        let mut chars = source[..offset.min(source.len())].char_indices().peekable();
        let mut previous = '\n';
        while let Some((at, c)) = chars.next() {
            match open.quote {
                Some(('"', _)) if c == '\\' => {
                    chars.next();
                }
                Some(('\'', _))
                    if c == '\'' && chars.peek().is_some_and(|&(_, next)| next == '\'') =>
                {
                    chars.next();
                }
                Some((quote, _)) if c == quote => open.quote = None,
                Some(_) => {}
                None => match c {
                    '#' if previous.is_whitespace() => {
                        while chars.peek().is_some_and(|&(_, next)| next != '\n') {
                            chars.next();
                        }
                    }
                    // A quote opens a scalar only where one starts, not inside a plain one.
                    '"' | '\''
                        if previous.is_whitespace()
                            || matches!(previous, ':' | ',' | '[' | '{' | '-') =>
                    {
                        open.quote = Some((c, at))
                    }
                    '{' | '[' => open.brackets.push((c, at)),
                    '}' | ']' => {
                        open.brackets.pop();
                    }
                    _ => {}
                },
            }
            previous = c;
        }
        open
    }
}

/// Byte offsets of character indexes: the parser counts characters, spans count bytes.
struct CharOffsets(Vec<usize>);

impl CharOffsets {
    fn new(source: &str) -> Self {
        let mut offsets: Vec<usize> = source.char_indices().map(|(offset, _)| offset).collect();
        offsets.push(source.len());
        CharOffsets(offsets)
    }

    fn byte(&self, index: usize) -> usize {
        self.0.get(index).or(self.0.last()).copied().unwrap_or(0)
    }

    fn span(&self, span: YamlSpan) -> Span {
        Span::new(self.byte(span.start.index()), self.byte(span.end.index()))
    }
}

struct Reader<'a> {
    events: Parser<'a, StrInput<'a>>,
    offsets: &'a CharOffsets,
    source: &'a str,
    depth: usize,
}

impl<'a> Reader<'a> {
    fn next(&mut self) -> Result<(Event<'a>, YamlSpan), Error> {
        match self.events.next() {
            Some(Ok(event)) => Ok(event),
            Some(Err(error)) => {
                let offset = self.offsets.byte(error.marker().index());
                Err(syntax(self.source, offset, error.info()))
            }
            None => Err(Error::new("unexpected end of the YAML stream")),
        }
    }

    fn error(&self, span: YamlSpan, message: impl Into<String>) -> Error {
        Error::at_span(self.offsets.span(span), message)
    }

    fn node(&mut self, event: Event<'a>, span: YamlSpan) -> Result<Node, Error> {
        match event {
            Event::Alias(_) => Err(self.error(
                span,
                "aliases are not allowed: use `defaults` for repeated values",
            )),
            Event::Scalar(text, style, anchor, tag) => {
                self.plain_only(span, anchor, tag.is_some())?;
                let span = self.offsets.span(span);
                Ok(Node {
                    value: scalar(text, style).map_err(|message| Error::at_span(span, message))?,
                    span,
                })
            }
            Event::SequenceStart(anchor, tag) => {
                self.plain_only(span, anchor, tag.is_some())?;
                self.enter(span)?;
                let mut items = Vec::new();
                loop {
                    let (event, item_span) = self.next()?;
                    if let Event::SequenceEnd = event {
                        self.depth -= 1;
                        return Ok(Node {
                            value: Value::Array(items),
                            span: self.joined(span, item_span),
                        });
                    }
                    items.push(self.node(event, item_span)?);
                }
            }
            Event::MappingStart(anchor, tag) => {
                self.plain_only(span, anchor, tag.is_some())?;
                self.enter(span)?;
                let mut members: Vec<Member> = Vec::new();
                let mut keys: HashMap<String, Span> = HashMap::new();
                loop {
                    let (event, key_span) = self.next()?;
                    let key = match event {
                        Event::MappingEnd => {
                            self.depth -= 1;
                            return Ok(Node {
                                value: Value::Object(members),
                                span: self.joined(span, key_span),
                            });
                        }
                        Event::Scalar(text, ScalarStyle::Plain, 0, None) if text == "<<" => {
                            return Err(self.error(
                                key_span,
                                "merge keys are not allowed: use `defaults` for repeated values",
                            ));
                        }
                        Event::Scalar(text, _, anchor, tag) => {
                            self.plain_only(key_span, anchor, tag.is_some())?;
                            text.into_owned()
                        }
                        _ => return Err(self.error(key_span, "a key must be a string")),
                    };
                    let key_span = self.offsets.span(key_span);
                    let first = if members.len() < SCANNED_KEYS {
                        let same = members.iter().find(|member| member.key == key);
                        same.map(|member| member.key_span)
                    } else {
                        if keys.is_empty() {
                            keys.extend(members.iter().map(|m| (m.key.clone(), m.key_span)));
                        }
                        keys.insert(key.clone(), key_span)
                    };
                    if let Some(first) = first {
                        return Err(Error::at_span(key_span, format!("repeated key `{key}`"))
                            .first_at(first));
                    }
                    let (event, value_span) = self.next()?;
                    let mut value = self.node(event, value_span)?;
                    if let Value::Array(_) = value.value {
                        value.span.start = self.list_start(key_span, value.span.start);
                    }
                    members.push(Member {
                        key,
                        key_span,
                        value,
                    });
                }
            }
            _ => Err(self.error(span, "unexpected YAML event")),
        }
    }

    /// Where the list of a key starts. The parser reports one whose `-` stand in the key's
    /// column from past the first of them.
    fn list_start(&self, key: Span, start: usize) -> usize {
        // Not past the key: a document may be one long line.
        let Some(newline) = self.source[key.end..start].rfind('\n') else {
            return start;
        };
        let text = self.source[key.end + newline + 1..].trim_start_matches(' ');
        if text.starts_with('-') {
            self.source.len() - text.len()
        } else {
            start
        }
    }

    /// The tree is built by recursion: unbounded nesting overflows the stack of a thread
    /// reading a subscription, which aborts the process.
    fn enter(&mut self, span: YamlSpan) -> Result<(), Error> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.error(span, "exceeded max depth"));
        }
        Ok(())
    }

    fn plain_only(&self, span: YamlSpan, anchor: usize, tagged: bool) -> Result<(), Error> {
        if anchor != 0 {
            return Err(self.error(
                span,
                "anchors are not allowed: use `defaults` for repeated values",
            ));
        }
        if tagged {
            return Err(self.error(span, "tags are not allowed"));
        }
        Ok(())
    }

    fn joined(&self, start: YamlSpan, end: YamlSpan) -> Span {
        Span::new(
            self.offsets.byte(start.start.index()),
            self.offsets.byte(end.end.index()),
        )
    }
}

/// A scalar by the YAML 1.2 core schema; only plain scalars are typed.
fn scalar(text: Cow<'_, str>, style: ScalarStyle) -> Result<Value, String> {
    if style != ScalarStyle::Plain {
        return Ok(Value::String(text.into_owned()));
    }
    Ok(match text.as_ref() {
        "" | "~" | "null" | "Null" | "NULL" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" | "-.inf" | "-.Inf" | "-.INF"
        | ".nan" | ".NaN" | ".NAN" => {
            return Err(format!("`{text}`: infinity and NaN are not valid values"));
        }
        plain => match number(plain) {
            Some(number) => Value::Number(number),
            None => Value::String(text.into_owned()),
        },
    })
}

/// An integer or float of the core schema as a JSON number literal.
fn number(text: &str) -> Option<Number> {
    if let Some(digits) = text.strip_prefix("0x") {
        return radix(digits, 16);
    }
    if let Some(digits) = text.strip_prefix("0o") {
        return radix(digits, 8);
    }
    let (sign, unsigned) = match text.as_bytes().first()? {
        b'-' => ("-", &text[1..]),
        b'+' => ("", &text[1..]),
        _ => ("", text),
    };
    let (mantissa, exponent) = match unsigned.find(['e', 'E']) {
        Some(index) => (&unsigned[..index], Some(&unsigned[index + 1..])),
        None => (unsigned, None),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (mantissa, None),
    };
    let digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole)
        || !fraction.is_none_or(digits)
        || (whole.is_empty() && fraction.is_none_or(str::is_empty))
    {
        return None;
    }
    if let Some(exponent) = exponent {
        let exponent_digits = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
        if exponent_digits.is_empty() || !digits(exponent_digits) {
            return None;
        }
    }
    let whole = whole.trim_start_matches('0');
    let mut literal = format!("{sign}{}", if whole.is_empty() { "0" } else { whole });
    if let Some(fraction) = fraction.filter(|fraction| !fraction.is_empty()) {
        literal.push('.');
        literal.push_str(fraction);
    }
    if let Some(exponent) = exponent {
        literal.push('e');
        literal.push_str(exponent);
    }
    if literal == "-0" {
        literal = "0".to_string();
    }
    Some(Number::from_literal(literal))
}

fn radix(digits: &str, radix: u32) -> Option<Number> {
    if digits.is_empty() {
        return None;
    }
    u64::from_str_radix(digits, radix).ok().map(Number::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> Value {
        parse(text).unwrap().value
    }

    fn error(text: &str) -> String {
        parse(text).unwrap_err().located(text.as_bytes())
    }

    fn rendered(text: &str) -> String {
        parse(text).unwrap_err().rendered(text.as_bytes())
    }

    #[test]
    fn syntax_error_shows_its_line() {
        assert_eq!(
            rendered("a: 1\nb: [1, 2\nc: 3\n"),
            "3:2: illegal placement of ':' indicator\n  |\n3 | c: 3\n  |  ^"
        );
        assert_eq!(
            rendered("{\"a\": 1,, \"b\": 2}"),
            "1:9: expected a value: an empty item, or a doubled `,`?\n  |\n1 | {\"a\": 1,, \"b\": 2}\n  |         ^"
        );
    }

    #[test]
    fn a_list_in_the_column_of_its_key_starts_at_its_first_dash() {
        for (list, source) in [
            ("- a: 1\n- a: 2", "p:\n- a: 1\n- a: 2\nq: 1\n"),
            ("- # x\n  a: 1", "p: # c\n# d\n- # x\n  a: 1\nq: 1\n"),
            ("-\r\n  a: 1", "p:\r\n-\r\n  a: 1\r\nq: 1\r\n"),
            ("- - 1", "p:\n- - 1\nq: 1\n"),
            ("- [1]", "p:\n- [1]\nq: 1\n"),
            ("- 1", "p:\n  - 1\nq: 1\n"),
            ("[1]", "- p: [1]\n"),
            ("[1]", "- p:\n    [1]\n"),
        ] {
            let value = match value(source) {
                Value::Array(mut items) => items.remove(0).value,
                value => value,
            };
            let Value::Object(members) = value else {
                panic!("not a mapping: {source:?}")
            };
            let start = members[0].value.span.start;
            assert!(
                source[start..].starts_with(list),
                "{source:?}: from {start}"
            );
        }
    }

    /// Nanoseconds this thread ran, which other load on the machine does not stretch.
    fn cpu_time() -> u64 {
        let stat = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap();
        stat.split(' ').next().unwrap().parse().unwrap()
    }

    #[test]
    fn lists_on_one_line_parse_in_linear_time() {
        let spent = |separator: &str| {
            let text = format!("[{}]", vec!["{k: [1]}"; 100_000].join(separator));
            let start = cpu_time();
            assert!(parse(&text).is_ok());
            cpu_time() - start
        };
        let (lines, one_line) = (spent(",\n"), spent(", "));
        assert!(
            one_line < lines * 3,
            "one line: {one_line} ns, a line each: {lines} ns"
        );
    }

    /// A subscription is another's to write: a mapping of many keys must not hold a thread for
    /// the square of them.
    #[test]
    fn mappings_of_many_keys_parse_in_linear_time() {
        const KEYS: usize = 30_000;
        let lines = |line: &dyn Fn(usize) -> String| (0..KEYS).map(line).collect::<String>();
        let apart = lines(&|n| format!("- k{n}: 1\n"));
        let together = lines(&|n| format!("k{n}: 1\n"));
        let repeated = together.clone() + &lines(&|n| format!("k{}: 2\n", n % 2));
        let merged = format!(
            "m: &m\n{}x:\n  <<: *m\n  a: 1\n",
            lines(&|n| format!("  k{n}: 1\n"))
        );
        let spent = |parses: &dyn Fn() -> bool| {
            let start = cpu_time();
            assert!(parses());
            cpu_time() - start
        };
        let native = |text: &str| spent(&|| parse(text).is_ok());
        let clash = |text: &str| spent(&|| clash::parse(text).is_ok());
        let (many, one) = (native(&apart), native(&together));
        assert!(one < many * 4, "{one} ns, a mapping each: {many} ns");
        let many = clash(&apart);
        for text in [&together, &repeated, &merged] {
            let one = clash(text);
            assert!(one < many * 4, "{one} ns, a mapping each: {many} ns");
        }
    }

    #[test]
    fn core_schema_scalars() {
        let Value::Object(members) = value(
            "a: no\nb: true\nc: 0x1F\nd: 0o17\ne: 1.5e3\nf: ~\ng: '12'\nh: 0755\ni: .5\nj: +3\n",
        ) else {
            panic!("not a mapping")
        };
        let values: Vec<_> = members
            .into_iter()
            .map(|member| member.value.value)
            .collect();
        assert_eq!(
            values,
            vec![
                Value::String("no".into()),
                Value::Bool(true),
                Value::Number(Number::from(31u64)),
                Value::Number(Number::from(15u64)),
                Value::Number(Number::from_literal("1.5e3")),
                Value::Null,
                Value::String("12".into()),
                Value::Number(Number::from(755u64)),
                Value::Number(Number::from_literal("0.5")),
                Value::Number(Number::from(3u64)),
            ]
        );
    }

    #[test]
    fn rejects_what_the_schema_excludes() {
        assert_eq!(
            error("a: 1\nb:\n  c: 2\na: 3\n"),
            "4:1: repeated key `a` (first at 1:1)"
        );
        // The same past the keys searched without a table, whichever of them is repeated.
        let keys = |count: usize| {
            (1..=count)
                .map(|n| format!("k{n}: 1\n"))
                .collect::<String>()
        };
        for (count, repeated) in [
            (SCANNED_KEYS - 1, 1),
            (SCANNED_KEYS, 1),
            (SCANNED_KEYS, SCANNED_KEYS),
            (SCANNED_KEYS + 1, 1),
            (SCANNED_KEYS + 1, SCANNED_KEYS + 1),
        ] {
            assert_eq!(
                error(&format!("{}k{repeated}: 2\n", keys(count))),
                format!(
                    "{}:1: repeated key `k{repeated}` (first at {repeated}:1)",
                    count + 1
                )
            );
        }
        assert_eq!(
            error("a: &x 1\n"),
            "1:4: anchors are not allowed: use `defaults` for repeated values"
        );
        assert_eq!(error("a: !!str 1\n"), "1:4: tags are not allowed");
        assert_eq!(
            error("b: 1\n<<: {}\n"),
            "2:1: merge keys are not allowed: use `defaults` for repeated values"
        );
        assert_eq!(
            error("a: 1\n---\nb: 2\n"),
            "2:1: a configuration is one YAML document"
        );
        assert_eq!(
            error("a: .nan\n"),
            "1:4: `.nan`: infinity and NaN are not valid values"
        );
        assert_eq!(error("a: [1\n"), "1:4: unclosed `[`: no `]` closes it");
        assert_eq!(
            error("a: {b: {c: 1}\nd: 2\n"),
            "1:4: unclosed `{`: no `}` closes it"
        );
        assert_eq!(
            error("a: 1\nb: \"x:443\nc: 2\n"),
            "2:4: unclosed quote `\"`"
        );
        assert_eq!(error("a: 'it''s\nb: 2\n"), "1:4: unclosed quote `'`");
        assert_eq!(
            error("a: {b: 1,,}\n"),
            "1:10: expected a value: an empty item, or a doubled `,`?"
        );
    }

    #[test]
    fn spans_count_bytes() {
        let source = "имя: значение\nключ: 1\n";
        let Value::Object(members) = value(source) else {
            panic!("not a mapping")
        };
        assert_eq!(members[1].key_span.line_column(source.as_bytes()), (2, 1));
        assert_eq!(members[0].value.span.line_column(source.as_bytes()), (1, 6));
    }

    #[test]
    fn nesting_is_bounded() {
        let deep = ": ".repeat(10_000) + "x";
        assert!(parse(&deep).is_err());
        let fine = "- ".repeat(MAX_DEPTH) + "x";
        assert!(parse(&fine).is_ok());
        let over = "- ".repeat(MAX_DEPTH + 1) + "x";
        assert!(parse(&over).is_err());
    }

    #[test]
    fn empty_document_is_null() {
        assert_eq!(value(""), Value::Null);
        assert_eq!(value("# comment\n"), Value::Null);
    }
}
