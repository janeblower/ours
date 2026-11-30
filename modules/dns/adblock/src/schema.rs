//! The `adblock` section as it is written, for the configuration's schema.

use ours_config::schema::{any, block, list_of, map_of, object, one_of, string, strings};
use ours_json::Value;

pub fn adblock(_: &ours_api::config::Decoders) -> Value {
    let names = |names: &[&str]| block(names.iter().map(|name| name.to_string()).collect());
    let list = one_of(vec![
        string(),
        names(&["url", "update", "via", "path", "enabled"]),
    ]);
    let client = object(&[
        ("match", names(&["source", "inbound", "user"])),
        ("lists", any()),
        ("enabled", any()),
    ]);
    object(&[
        ("enabled", any()),
        (
            "block_response",
            one_of(vec![
                strings(&["null_ip", "nxdomain", "refused"]),
                names(&["ip"]),
            ]),
        ),
        ("blocked_ttl", any()),
        ("check_answers", any()),
        ("enforce_on_route", any()),
        ("lists", map_of(list.clone())),
        ("allow_lists", map_of(list)),
        ("rules", list_of(string())),
        ("clients", map_of(client)),
        ("stats", names(&["retention", "path"])),
        ("log", names(&["size", "file", "anonymize_client"])),
    ])
}
