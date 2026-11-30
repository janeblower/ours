//! Decoding behaviour checked against sing-box 1.14.4.

use ours_codec::types::{Duration, Listable};
use ours_codec::{Cx, Decode, Encode, Error, Options, decode_new};

#[derive(Options, Default, Debug, PartialEq)]
struct Listen {
    listen_port: u16,
    tcp_keep_alive: Duration,
    detour: String,
}

#[derive(Options, Default, Debug, PartialEq)]
struct Shadow {
    detour: String,
}

#[derive(Options, Default, Debug, PartialEq)]
struct Inner {
    level: String,
    output: String,
}

#[derive(Options, Default, Debug, PartialEq)]
struct Outer {
    #[config(flatten)]
    listen: Listen,
    // Promoted `detour` from both embedded structs at the same depth: Go hides it.
    #[config(flatten)]
    shadow: Shadow,
    log: Option<Inner>,
    domain: Listable<String>,
    port: Listable<u16>,
    #[config(skip)]
    internal: bool,
    #[config(rename = "$schema")]
    schema: String,
}

fn decode(text: &str) -> Result<Outer, Error> {
    let node = ours_json::parse(text.as_bytes()).unwrap();
    decode_new(&node, &mut Cx::new())
}

fn encode(value: &Outer) -> String {
    ours_json::to_string_pretty(&value.encode())
}

#[test]
fn keys_fold_case_and_prefer_exact() {
    let outer = decode(r#"{"LISTEN_PORT": 1, "Log": {"LEVEL": "info", "level": "warn"}}"#).unwrap();
    assert_eq!(outer.listen.listen_port, 1);
    assert_eq!(outer.log.unwrap().level, "warn");
    let outer = decode(r#"{"$ſchema": "x"}"#).unwrap();
    assert_eq!(outer.schema, "x");
}

#[test]
fn repeated_keys_merge() {
    let outer = decode(
        r#"{"log": {"level": "info"}, "log": {"output": "x"}, "listen_port": 1, "listen_port": 2}"#,
    )
    .unwrap();
    assert_eq!(
        outer.log,
        Some(Inner {
            level: "info".into(),
            output: "x".into()
        })
    );
    assert_eq!(outer.listen.listen_port, 2);
}

#[test]
fn null_leaves_values() {
    let outer =
        decode(r#"{"listen_port": 5, "listen_port": null, "log": {"level": "x"}, "domain": null}"#)
            .unwrap();
    assert_eq!(outer.listen.listen_port, 5);
    assert!(outer.log.is_some());
    let outer = decode(r#"{"log": {"level": "x"}, "log": null}"#).unwrap();
    assert_eq!(outer.log, None);
    let error = decode(r#"{"tcp_keep_alive": null}"#).unwrap_err();
    assert_eq!(
        error.to_string(),
        "tcp_keep_alive: \"\" is not a duration: write it as 30s, 5m or 1h30m"
    );
}

#[test]
fn unknown_and_hidden_fields() {
    let error = decode(r#"{"log": {"foo": 1}}"#).unwrap_err();
    assert_eq!(
        error.to_string(),
        "log.foo: unknown field `foo`, expected one of: level, output"
    );
    assert!(decode(r#"{"detour": "x"}"#).is_err());
    assert!(decode(r#"{"internal": true}"#).is_err());
    let mut cx = Cx::new();
    cx.disallow_unknown = false;
    let node = ours_json::parse(br#"{"foo": 1, "listen_port": 3}"#).unwrap();
    let mut outer = Outer::default();
    outer.decode(&node, &mut cx).unwrap();
    assert_eq!(outer.listen.listen_port, 3);
}

#[test]
fn integers_are_literals() {
    assert!(decode(r#"{"listen_port": 5.0}"#).is_err());
    assert!(decode(r#"{"listen_port": 70000}"#).is_err());
    assert!(decode(r#"{"listen_port": -1}"#).is_err());
    assert!(decode(r#"{"listen_port": "5"}"#).is_err());
}

#[test]
fn listable() {
    let outer = decode(r#"{"domain": "a", "port": [80, 443]}"#).unwrap();
    assert_eq!(outer.domain.0, vec!["a".to_string()]);
    assert_eq!(outer.port.0, vec![80, 443]);
    let outer = decode(r#"{"domain": [null]}"#).unwrap();
    assert_eq!(outer.domain.0, vec![String::new()]);
    let error = decode(r#"{"port": [80, "x"]}"#).unwrap_err();
    assert_eq!(
        error.to_string(),
        "port[1]: expected an integer, found a string"
    );
}

#[test]
fn encodes_in_field_order() {
    let outer = decode(r#"{"$schema": "s", "domain": ["a"], "port": [1, 2], "tcp_keep_alive": "1.5d", "listen_port": 1}"#).unwrap();
    assert_eq!(
        encode(&outer),
        "{\n  \"listen_port\": 1,\n  \"tcp_keep_alive\": \"36h0m0s\",\n  \"domain\": \"a\",\n  \"port\": [\n    1,\n    2\n  ],\n  \"$schema\": \"s\"\n}\n"
    );
}

#[test]
fn byte_slices_take_base64() {
    let decode_bytes = |text: &str| {
        decode_new::<Vec<u8>>(&ours_json::parse(text.as_bytes()).unwrap(), &mut Cx::new())
    };
    assert_eq!(decode_bytes(r#""AAEC""#).unwrap(), vec![0, 1, 2]);
    assert_eq!(decode_bytes(r#""""#).unwrap(), Vec::<u8>::new());
    assert_eq!(decode_bytes("[3, 4]").unwrap(), vec![3, 4]);
    assert_eq!(
        decode_bytes(r#""AAE""#).unwrap_err().message,
        "not base64: a bad character at byte 0"
    );
    assert!(
        decode_new::<Vec<u16>>(&ours_json::parse(br#""AAEC""#).unwrap(), &mut Cx::new()).is_err()
    );
}
