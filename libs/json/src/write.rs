use crate::{Node, Value};

/// Writes a value the way Go's `json.Encoder` does with `SetIndent("", "  ")`, including the
/// trailing newline and the escaping of `<`, `>`, `&`, U+2028 and U+2029.
pub fn write_pretty(out: &mut String, value: &Value) {
    write_value(out, value, 0);
    out.push('\n');
}

pub fn to_string_pretty(value: &Value) -> String {
    let mut out = String::new();
    write_pretty(&mut out, value);
    out
}

/// Appends a compact JSON value without a trailing newline.
pub fn write_compact(out: &mut String, value: &Value) {
    match value {
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_compact(out, &item.value);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (i, member) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, &member.key);
                out.push(':');
                write_compact(out, &member.value.value);
            }
            out.push('}');
        }
        scalar => write_value(out, scalar, 0),
    }
}

fn write_value(out: &mut String, value: &Value, depth: usize) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(number.as_str()),
        Value::String(text) => write_string(out, text),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, depth + 1);
                write_node(out, item, depth + 1);
            }
            newline(out, depth);
            out.push(']');
        }
        Value::Object(members) => {
            if members.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (i, member) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, depth + 1);
                write_string(out, &member.key);
                out.push_str(": ");
                write_node(out, &member.value, depth + 1);
            }
            newline(out, depth);
            out.push('}');
        }
    }
}

fn write_node(out: &mut String, node: &Node, depth: usize) {
    write_value(out, &node.value, depth);
}

fn newline(out: &mut String, depth: usize) {
    out.push('\n');
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write_string(out: &mut String, text: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{0}'..='\u{1f}' | '\u{2028}' | '\u{2029}' => {
                let code = c as u32;
                out.push_str("\\u");
                for shift in [12, 8, 4, 0] {
                    out.push(HEX[((code >> shift) & 0xf) as usize] as char);
                }
            }
            _ => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Member, Number, parse};

    #[test]
    fn layout_matches_go() {
        let value = Value::Object(vec![
            Member::new(
                "a",
                Value::Array(vec![
                    Value::Number(Number::from(1i64)).into(),
                    Value::Bool(false).into(),
                ]),
            ),
            Member::new("b", Value::Object(vec![])),
            Member::new("c", Value::Array(vec![])),
            Member::new("d", Value::Object(vec![Member::new("e", Value::Null)])),
        ]);
        assert_eq!(
            to_string_pretty(&value),
            "{\n  \"a\": [\n    1,\n    false\n  ],\n  \"b\": {},\n  \"c\": [],\n  \"d\": {\n    \"e\": null\n  }\n}\n"
        );
    }

    #[test]
    fn escaping_matches_go() {
        let value = Value::String("<a&b>\"\\\u{1}\u{8}\u{c}\n\r\t\u{2028}\u{2029}é😀".to_string());
        assert_eq!(
            to_string_pretty(&value),
            "\"\\u003ca\\u0026b\\u003e\\\"\\\\\\u0001\\b\\f\\n\\r\\t\\u2028\\u2029é😀\"\n"
        );
    }

    #[test]
    fn compact_text_has_no_space_and_reads_back() {
        let text = r#"{"a":[1,"x\u003c",{}],"b":{"c":null,"d":[]},"e":-1.5e3}"#;
        let node = parse(text.as_bytes()).unwrap();
        let mut out = "before ".to_string();
        write_compact(&mut out, &node.value);
        assert_eq!(out, format!("before {text}"));
    }

    #[test]
    fn round_trip() {
        let text = "{\n  \"x\": [\n    \"y\",\n    -1.5e3\n  ]\n}\n";
        let node = parse(text.as_bytes()).unwrap();
        assert_eq!(to_string_pretty(&node.value), text);
    }
}
