//! The reload policy as inbounds, outbounds and the `reload` section carry it.

use ours_api::options::ReloadPolicy;
use ours_codec::Encode;
use ours_config::options::ReloadOptions;

/// An inbound or an outbound, of which this is all the kernel reads.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
struct Entity {
    #[config(rename = "type", always)]
    type_name: String,
    reload: Option<ReloadPolicy>,
    listen_port: u16,
}

#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
struct Sections {
    reload: Option<ReloadOptions>,
    inbounds: Vec<Entity>,
    outbounds: Vec<Entity>,
}

fn parse(text: &str) -> ours_codec::Result<Sections> {
    let node = ours_json::parse(text.as_bytes()).unwrap();
    let mut sections = Sections::default();
    ours_codec::Cx::new().with_disallow(true, |cx| {
        ours_codec::decode_struct(&mut sections, &node, cx)
    })?;
    Ok(sections)
}

#[test]
fn policies_round_trip_and_the_default_is_left_out() {
    let options = parse(
        r#"{"reload": {"connections": "keep"},
            "inbounds": [{"type": "mixed", "reload": "close", "listen_port": 1}],
            "outbounds": [{"type": "direct", "reload": "reroute_changed"}, {"type": "block"}]}"#,
    )
    .unwrap();
    let text = ours_json::to_string_pretty(&options.encode());
    assert_eq!(parse(&text).unwrap(), options);
    assert!(
        text.contains(r#""reload": "reroute_changed""#),
        "set explicitly, so it overrides the default"
    );
    assert_eq!(text.matches("reload").count(), 3, "{text}");
    let default = ours_json::to_string_pretty(
        &parse(r#"{"reload": {"connections": "reroute_changed"}}"#)
            .unwrap()
            .encode(),
    );
    assert_eq!(default, "{\n  \"reload\": {}\n}\n");
}

#[test]
fn unknown_policies_fail() {
    let error = parse(r#"{"outbounds": [{"type": "direct", "reload": "restart"}]}"#).unwrap_err();
    assert!(
        error.to_string().contains("unknown reload policy: restart"),
        "{error}"
    );
    assert!(
        parse(r#"{"reload": {"connection": "keep"}}"#).is_err(),
        "unknown fields fail as elsewhere"
    );
}
