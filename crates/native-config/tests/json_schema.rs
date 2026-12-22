//! The JSON Schema the loader puts together from the parts modules describe: what the format
//! takes follows it.

use crate::common;

use std::path::Path;

use ours_json::{Node, Value};

/// Where `node` breaks `schema`, for the subset the schema uses.
fn violation(root: &Value, schema: &Value, node: &Node, path: &str) -> Option<String> {
    let Value::Object(rules) = schema else {
        return None;
    };
    let rule = |key: &str| {
        rules
            .iter()
            .find(|member| member.key == key)
            .map(|member| &member.value.value)
    };
    if let Some(Value::String(reference)) = rule("$ref") {
        let name = reference
            .strip_prefix("#/$defs/")
            .unwrap_or_else(|| panic!("a reference outside $defs: {reference}"));
        let Value::Object(top) = root else {
            return None;
        };
        let Some(Value::Object(parts)) = top
            .iter()
            .find(|member| member.key == "$defs")
            .map(|member| &member.value.value)
        else {
            panic!("no $defs")
        };
        let part = parts
            .iter()
            .find(|member| member.key == name)
            .unwrap_or_else(|| panic!("no part `{name}` in $defs"));
        return violation(root, &part.value.value, node, path);
    }
    if let Some(Value::Array(choices)) = rule("anyOf") {
        let errors: Vec<String> = choices
            .iter()
            .filter_map(|choice| violation(root, &choice.value, node, path))
            .collect();
        return (errors.len() == choices.len()).then(|| errors.join(" | "));
    }
    if let Some(Value::Array(values)) = rule("enum") {
        return (!values.iter().any(|value| value.value == node.value))
            .then(|| format!("{path}: not one of the listed values"));
    }
    let kind = match &node.value {
        Value::Object(_) => "object",
        Value::Array(_) => "array",
        Value::String(_) => "string",
        Value::Null => "null",
        _ => "scalar",
    };
    let allowed = match rule("type") {
        Some(Value::String(one)) => vec![one.as_str()],
        Some(Value::Array(many)) => many
            .iter()
            .filter_map(|value| match &value.value {
                Value::String(kind) => Some(kind.as_str()),
                _ => None,
            })
            .collect(),
        _ => return None,
    };
    if !allowed.contains(&kind) {
        return Some(format!("{path}: {kind}, expected {allowed:?}"));
    }
    match &node.value {
        Value::Object(members) => {
            for member in members {
                let property = match rule("properties") {
                    Some(Value::Object(properties)) => properties
                        .iter()
                        .find(|property| property.key == member.key)
                        .map(|property| &property.value.value),
                    _ => None,
                };
                let child = format!("{path}.{}", member.key);
                let found = match (property, rule("additionalProperties")) {
                    (Some(schema), _) => violation(root, schema, &member.value, &child),
                    (None, Some(Value::Bool(false))) => Some(format!("{child}: not in the schema")),
                    (None, Some(schema)) => violation(root, schema, &member.value, &child),
                    (None, None) => None,
                };
                if found.is_some() {
                    return found;
                }
            }
            None
        }
        Value::Array(items) => {
            let schema = rule("items")?;
            items.iter().enumerate().find_map(|(index, item)| {
                violation(root, schema, item, &format!("{path}[{index}]"))
            })
        }
        _ => None,
    }
}

fn check(schema: &Value, name: &str, yaml: &str) -> Result<(), String> {
    let node = ours_yaml::parse(yaml)
        .map_err(|error| format!("{name}: {}", error.located(yaml.as_bytes())))?;
    violation(schema, schema, &node, "").map_or(Ok(()), |error| Err(format!("{name}: {error}")))
}

#[test]
fn subscriptions_follow_the_schema() {
    let schema = ours_json::parse(ours_native_config::json_schema(&common::decoders()).as_bytes())
        .unwrap()
        .value;
    let yaml = "subscriptions:
  work:
    remote:
      url: https://panel.example/sub
      update: 1h
      via: direct
      headers:
        User-Agent: Happ
    rename:
      - pattern: '^DE-(.*)$'
        to: 'Germany $1'
    include: '(?i)germany'
    protocols: [vless]
    patch:
      tls:
        utls:
          fingerprint: firefox
      mux: null
groups:
  main:
    members:
      - direct
      - match: \"work/*\"
";
    check(&schema, "subscriptions", yaml).unwrap();
    assert!(check(&schema, "unknown", "subscriptions:\n  work:\n    url: x\n").is_err());
}

#[test]
fn the_corpus_follows_the_schema() {
    let schema = ours_json::parse(ours_native_config::json_schema(&common::decoders()).as_bytes())
        .unwrap()
        .value;
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut paths: Vec<_> = std::fs::read_dir(corpus)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    assert!(
        paths.len() > 200,
        "the corpus is missing: {} files",
        paths.len()
    );
    // These load, and the build then refuses a field of theirs that is not implemented: the
    // schema leaves such fields out.
    const REFUSED_BY_THE_BUILD: &[&str] = &[
        "proto-shadowsocks-inbound-destinations.yaml",
        "proto-shadowsocks-inbound-relay.yaml",
        "shared-mixed-inbound-full.yaml",
    ];
    // The loader takes the HTTP/2 and HTTP/3 options of an HTTP client, which do nothing while
    // requests go over HTTP/1.1; the schema leaves them out.
    const INERT: &[&str] = &[
        "idle_timeout",
        "stream_receive_window",
        "connection_receive_window",
    ];
    let failures: Vec<String> = paths
        .iter()
        .filter(|path| {
            !REFUSED_BY_THE_BUILD.contains(&path.file_name().unwrap().to_string_lossy().as_ref())
        })
        .filter_map(|path| {
            check(
                &schema,
                &path.file_name().unwrap().to_string_lossy(),
                &std::fs::read_to_string(path).unwrap(),
            )
            .err()
        })
        .filter(|failure| {
            !INERT.iter().any(|field| {
                failure.contains(".http_clients.")
                    && failure.ends_with(&format!(".{field}: not in the schema"))
            })
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} configurations break the schema:\n{}",
        failures.len(),
        failures
            .iter()
            .take(30)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
