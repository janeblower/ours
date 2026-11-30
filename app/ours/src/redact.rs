//! What `check --view` leaves out unless asked: the values that let someone else use the
//! servers, so that the output can be attached to a public issue.

use ours_json::Value;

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
            | "ech_key"
    ) || key.ends_with("_seed")
        || key.ends_with("_password")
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
        Value::Object(_) | Value::Null => {}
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
                    "url" | "download_url" => {
                        if let Value::String(text) = &mut member.value.value {
                            *text = url(text);
                        }
                    }
                    _ => json(&mut member.value.value),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| json(&mut item.value)),
        Value::String(text) => {
            // `objects` holds each object's YAML text.
            if text.contains('\n') || text.contains(':') {
                *text = yaml(text);
            }
        }
        _ => {}
    }
}

/// Replaces the secrets in YAML text, line by line: `key: value`, `- key: value`, `{key: value}`
/// and the items of a list under a secret key.
pub fn yaml(text: &str) -> String {
    let mut out = Vec::new();
    // The indentation of a secret key whose list follows on the next lines.
    let mut list_under: Option<usize> = None;
    for line in text.lines() {
        let indent = line.len() - line.trim_start().len();
        let body = line.trim_start().trim_start_matches("- ").trim_start();
        if let Some(under) = list_under {
            let item = line.trim_start().starts_with("- ");
            if indent > under || (indent == under && item) {
                out.push(match item {
                    true => format!("{}- {HIDDEN}", &line[..indent]),
                    false => line.to_string(),
                });
                continue;
            }
            list_under = None;
        }
        let Some((key, value)) = body.split_once(':') else {
            out.push(flow(line));
            continue;
        };
        let key = key.trim().trim_matches(['"', '\'']);
        if secret(key) {
            let prefix = &line[..line.len() - value.len()];
            match value.trim() {
                "" => {
                    list_under = Some(indent);
                    out.push(line.to_string());
                }
                value if value.starts_with('[') => out.push(format!("{prefix} [{HIDDEN}]")),
                _ => out.push(format!("{prefix} {HIDDEN}")),
            }
        } else if matches!(key, "url" | "download_url") {
            let prefix = &line[..line.len() - value.len()];
            out.push(format!(
                "{prefix} {}",
                url(value.trim().trim_matches(['"', '\'']))
            ));
        } else {
            out.push(flow(line));
        }
    }
    let mut joined = out.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

/// The secrets of a flow mapping on one line: `{name: a, password: b}`.
fn flow(line: &str) -> String {
    if !line.contains('{') {
        return line.to_string();
    }
    let mut out = String::new();
    let mut rest = line;
    while let Some(at) = rest.find(['{', ',']) {
        out.push_str(&rest[..=at]);
        rest = &rest[at + 1..];
        let Some((key, after)) = rest.split_once(':') else {
            break;
        };
        let name = key.trim().trim_matches(['"', '\'']);
        if !secret(name) || key.contains(['{', '}', ',']) {
            continue;
        }
        let end = after.find([',', '}']).unwrap_or(after.len());
        out.push_str(key);
        out.push_str(": ");
        out.push_str(HIDDEN);
        rest = &after[end..];
    }
    out.push_str(rest);
    out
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
    fn json_secrets_are_hidden() {
        let mut value = ours_json::parse(br#"{"users": [{"name": "a", "uuid": "b831"}], "short_id": ["01", "02"], "url": "https://h/x", "text": "password: p\nname: n"}"#).unwrap().value;
        json(&mut value);
        let text = ours_json::to_string_pretty(&value);
        for gone in ["b831", "\"01\"", "\"02\"", "/x", "password: p"] {
            assert!(!text.contains(gone), "`{gone}` is left in:\n{text}");
        }
        for kept in [
            "\"a\"",
            "https://h/REDACTED",
            "password: REDACTED\\nname: n",
        ] {
            assert!(text.contains(kept), "`{kept}` is not in:\n{text}");
        }
    }
}
