//! The loaded configuration for what shows it.

use ours_api::config::Blocks;
use ours_json::{Member, Value};

/// The configuration as the modules decoded it, for what shows it: each section under its key, each
/// inbound, outbound and rule-set by name as its `type` and its blocks. Rules are the ones the
/// router walks, so their positions are those a trace and the component graph speak of.
pub fn runtime(config: &ours_api::config::Config) -> Value {
    let entity = |blocks: &Blocks| {
        let mut members = vec![Member::new(
            "type",
            Value::String(blocks.kind().unwrap_or_default().to_string()),
        )];
        if let Value::Object(blocks) = blocks.canonical() {
            members.extend(blocks);
        }
        Value::Object(members)
    };
    let entities = |entities: &[(String, Blocks)]| {
        Value::Object(
            entities
                .iter()
                .map(|(name, blocks)| Member::new(name.as_str(), entity(blocks)))
                .collect(),
        )
    };
    let sections = config
        .sections
        .entries()
        .filter(|(_, decoded)| !matches!(decoded.canonical, Value::Null))
        .map(|(key, decoded)| Member::new(key, decoded.canonical.clone()))
        .collect();
    Value::Object(vec![
        Member::new("sections", Value::Object(sections)),
        Member::new("inbounds", entities(&config.inbounds)),
        Member::new("outbounds", entities(&config.outbounds)),
        Member::new("endpoints", entities(&config.endpoints)),
        Member::new("rule_sets", entities(&config.rule_sets)),
    ])
}
