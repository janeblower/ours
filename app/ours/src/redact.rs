//! What `check --view` leaves out unless asked: the values that let someone else use the
//! servers, so that the output can be attached to a public issue.

use ours_json::{Node, Span, Value};

const HIDDEN: &str = "REDACTED";

/// Whether the field named `key` holds a secret.
fn secret(key: &str) -> bool {
    matches!(
        key,
        "password"
            | "password_hash"
            | "uuid"
            | "private_key"
            | "pre_shared_key"
            | "preshared_key"
            | "psk"
            | "short_id"
            | "token"
            | "secret"
            | "auth"
            | "auth_str"
            | "key"
            | "client_key"
            | "ech_key"
            | "decryption"
            | "encryption"
            | "headers"
            | "hwid"
            // A transport's path finds the server for a prober; a file's names its owner.
            | "path"
            | "service_name"
    ) || key.ends_with("_seed")
        || key.ends_with("_password")
}

/// Whether the field named `key` is a URL whose path or query may be a token.
fn link(key: &str) -> bool {
    matches!(key, "url" | "download_url" | "remote")
}

/// `https://host/REDACTED`: a URL keeps where it goes, not what it carries; a subscription's
/// path or query is often its token.
fn url(value: &str) -> String {
    let Some((scheme, rest)) = value.split_once("://") else {
        return HIDDEN.to_string();
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    match rest.len() > host.len() {
        true => format!("{scheme}://{host}/{HIDDEN}"),
        false => format!("{scheme}://{host}"),
    }
}

fn hide(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(|item| hide(&mut item.value)),
        Value::Object(members) => members
            .iter_mut()
            .for_each(|member| hide(&mut member.value.value)),
        Value::Null => {}
        other => *other = Value::String(HIDDEN.to_string()),
    }
}

/// Replaces the secrets in a configuration as JSON.
pub fn json(value: &mut Value) {
    match value {
        Value::Object(members) => {
            for member in members {
                match member.key.as_str() {
                    key if secret(key) => hide(&mut member.value.value),
                    key if link(key) => match &mut member.value.value {
                        Value::String(text) => *text = url(text),
                        other => json(other),
                    },
                    _ => json(&mut member.value.value),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| json(&mut item.value)),
        _ => {}
    }
}

/// Replaces the secrets in the YAML `text` of each object.
pub fn objects(objects: &mut Value) {
    let Value::Object(objects) = objects else {
        return;
    };
    for object in objects {
        let Value::Object(fields) = &mut object.value.value else {
            continue;
        };
        for field in fields.iter_mut().filter(|field| field.key == "text") {
            if let Value::String(text) = &mut field.value.value {
                *text = yaml(text);
            }
        }
    }
}

/// Replaces the secrets in YAML text where the parser read them, so a block scalar, a flow
/// collection or a value on the next line is covered as a plain one is; text that does not
/// parse is hidden whole.
pub fn yaml(text: &str) -> String {
    let Ok(document) = ours_yaml::parse(text) else {
        return HIDDEN.to_string();
    };
    let mut edits = Vec::new();
    find(text, &document, &mut edits);
    edits.sort_by_key(|(span, _)| span.start);
    let mut out = String::new();
    let mut at = 0;
    for (span, with) in edits {
        // An alias repeats the span of its anchor.
        if span.start < at {
            continue;
        }
        out.push_str(&text[at..span.start]);
        out.push_str(&with);
        at = span.end;
    }
    out.push_str(&text[at..]);
    out
}

fn find(text: &str, node: &Node, edits: &mut Vec<(Span, String)>) {
    match &node.value {
        Value::Object(members) => {
            for member in members {
                match member.key.as_str() {
                    key if secret(key) => scalars(text, &member.value, &mut |span| {
                        edits.push((span, HIDDEN.to_string()))
                    }),
                    key if link(key) => match &member.value.value {
                        Value::String(link) => {
                            let target = url(link);
                            scalars(text, &member.value, &mut |span| {
                                edits.push((span, target.clone()))
                            });
                        }
                        _ => find(text, &member.value, edits),
                    },
                    _ => find(text, &member.value, edits),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| find(text, item, edits)),
        _ => {}
    }
}

/// The span of each scalar under `node`, without the line breaks after a block scalar.
fn scalars(text: &str, node: &Node, each: &mut impl FnMut(Span)) {
    match &node.value {
        Value::Array(items) => items.iter().for_each(|item| scalars(text, item, each)),
        Value::Object(members) => members
            .iter()
            .for_each(|member| scalars(text, &member.value, each)),
        Value::Null if node.span.start == node.span.end => {}
        _ => {
            let end = node.span.start + text[node.span.start..node.span.end].trim_end().len();
            if end > node.span.start {
                each(Span::new(node.span.start, end));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_secrets_are_hidden_and_the_rest_kept() {
        let text = "trojan:\n  listen: 127.0.0.1:443\n  users:\n    - name: alice\n      password: right\n  reality:\n    private_key: WOmd\n    short_id:\n      - 0123\n      - 4567\n    max_time_difference: 1m\n  peers: [{name: a, pre_shared_key: xyz}]\nsubscriptions:\n  work:\n    url: https://user:pw@example.com/sub/TOKEN?x=1\n";
        let expected = "trojan:\n  listen: 127.0.0.1:443\n  users:\n    - name: alice\n      password: REDACTED\n  reality:\n    private_key: REDACTED\n    short_id:\n      - REDACTED\n      - REDACTED\n    max_time_difference: 1m\n  peers: [{name: a, pre_shared_key: REDACTED}]\nsubscriptions:\n  work:\n    url: https://example.com/REDACTED\n";
        assert_eq!(yaml(text), expected);
    }

    #[test]
    fn yaml_secrets_are_hidden_however_written() {
        let text = "\
a:
  key: |
    -----BEGIN PRIVATE KEY-----
    LEAK1
    -----END PRIVATE KEY-----
  password: >-
    LEAK2
  uuid:
    \"LEAK3\"
  ? psk
  : LEAK4
  users: [{username: u, password: \"LEAK5,LEAK6\"}, {username: v, password: \"LEAK7}LEAK8\"}]
  decryption: mlkem768x25519plus.native.600s.LEAK9
  remote: https://panel.example.com/sub/LEAK10
  headers: {Authorization: Bearer LEAK11}
  hwid: LEAK12
  transport: {xhttp: {path: /LEAK15}, grpc: {service_name: LEAK16}}
  sub:
    remote:
      url: https://panel.example.com/sub/LEAK13
      headers:
        Authorization: LEAK14
listen: 127.0.0.1:443
";
        let out = yaml(text);
        assert!(!out.contains("LEAK"), "a secret is left in:\n{out}");
        for kept in [
            "listen: 127.0.0.1:443",
            "username: u",
            "https://panel.example.com/REDACTED",
        ] {
            assert!(out.contains(kept), "`{kept}` is not in:\n{out}");
        }
        assert!(ours_yaml::parse(&out).is_ok(), "not YAML any more:\n{out}");
        assert_eq!(yaml("a: [b"), HIDDEN);
    }

    #[test]
    fn json_secrets_are_hidden() {
        let mut value = ours_json::parse(br#"{"users": [{"name": "a", "uuid": "b831"}], "short_id": ["01", "02"], "url": "https://h/x", "listen": "[::1]:443", "tls": {"client_key": "PEMKEY"}, "remote": {"url": "https://h/y", "headers": {"A": "hdr"}}}"#).unwrap().value;
        json(&mut value);
        let text = ours_json::to_string_pretty(&value);
        for gone in ["b831", "\"01\"", "\"02\"", "/x", "/y", "PEMKEY", "hdr"] {
            assert!(!text.contains(gone), "`{gone}` is left in:\n{text}");
        }
        for kept in ["\"a\"", "https://h/REDACTED", "[::1]:443"] {
            assert!(text.contains(kept), "`{kept}` is not in:\n{text}");
        }
    }

    /// Every field of the configuration schema whose name suggests a secret is either hidden or
    /// named here as not one, so a new field has to be decided on.
    #[test]
    fn every_secret_field_of_the_schema_is_hidden() {
        const HINTS: &[&str] = &[
            "pass", "secret", "token", "uuid", "psk", "seed", "auth", "crypt", "header", "url",
            "remote", "hwid", "key", "_id", "cert",
        ];
        const PUBLIC: &[&str] = &[
            "auth_timeout",
            "auth_user",
            "cache_id",
            "certificate",
            "certificate_directory_path",
            "certificate_path",
            "certificate_public_key_sha256",
            "certificate_sha256",
            "client_auth",
            "data_key",
            "domain_keyword",
            "early_data_header_name",
            "header",
            "key_path",
            "no_grpc_header",
            "no_sse_header",
            "public_key",
            "public_key_sha256",
            "user_id",
        ];
        fn names(value: &Value, out: &mut Vec<String>) {
            match value {
                Value::Object(members) => {
                    for member in members {
                        if let ("properties", Value::Object(fields)) =
                            (member.key.as_str(), &member.value.value)
                        {
                            out.extend(fields.iter().map(|field| field.key.clone()));
                        }
                        names(&member.value.value, out);
                    }
                }
                Value::Array(items) => items.iter().for_each(|item| names(&item.value, out)),
                _ => {}
            }
        }
        let schema = ours_json::parse(include_bytes!("../tests/schema.json")).unwrap();
        let mut fields = Vec::new();
        names(&schema.value, &mut fields);
        fields.sort();
        fields.dedup();
        let mut checked = 0;
        for field in fields.iter().filter(|field| {
            HINTS.iter().any(|hint| field.contains(hint)) && !PUBLIC.contains(&field.as_str())
        }) {
            checked += 1;
            let text = yaml(&format!("{field}: LEAK/LEAK\n"));
            assert!(!text.contains("LEAK"), "`{field}` is shown in YAML: {text}");
            let mut value = ours_json::parse(format!(r#"{{"{field}": "LEAK/LEAK"}}"#).as_bytes())
                .unwrap()
                .value;
            json(&mut value);
            let text = ours_json::to_string_pretty(&value);
            assert!(!text.contains("LEAK"), "`{field}` is shown in JSON: {text}");
        }
        assert!(
            checked > 10,
            "only {checked} fields look secret: {fields:?}"
        );
    }
}
