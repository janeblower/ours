//! The `admin` section keeps no password: a plain one, a weak hash or an unknown field is refused
//! where it is written.
#![cfg(feature = "api")]

use ours_api::Provide;
use ours_config::options::DirectOutboundOptions;
use ui::options::{AdminOptions, AdminRole};

const MINIMAL: &str =
    "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n";

fn load_text(source: &str) -> Result<ours_api::config::Config, String> {
    let sections = ui::MODULE
        .provides
        .iter()
        .filter_map(|provide| match provide {
            Provide::Section { key, kind, decode } => Some((*key, *kind, *decode)),
            _ => None,
        })
        .collect();
    let outbounds: Vec<(_, _, ours_api::config::BlockDecoder)> = vec![(
        "outbounds",
        "direct",
        ours_config::dialer::<DirectOutboundOptions>,
    )];
    let decoders =
        ours_kernel::modules::own(ours_api::config::Decoders::new(outbounds, Vec::new()))
            .with_sections(sections);
    ours_native_config::load(source, &decoders).map_err(|error| error.located(source.as_bytes()))
}

#[test]
fn the_admin_section_takes_argon2id_hashes_only() {
    const HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$4p2ZHXpTjQ7bYH5ZB0w1ul2zP8dEXbu4p8bBxi9Fvqc";
    let config = load_text(&format!("version: 1\nadmin:\n  listen: 127.0.0.1:9090\n  users:\n    - username: prom\n      password_hash: '{HASH}'\n      role: metrics\n{MINIMAL}")).unwrap();
    let admin = config.sections.get::<AdminOptions>("admin").unwrap();
    assert_eq!(
        (admin.listen.as_str(), admin.users[0].role),
        ("127.0.0.1:9090", AdminRole::Metrics)
    );
    for (users, expected) in [
        (
            "    - username: a\n      password: hunter2\n",
            "5:17: a password is not kept",
        ),
        (
            "    - username: a\n      password_hash: '$argon2id$v=19$m=8192,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2g'\n",
            "5:22: argon2id cost m=8192,t=2 is too weak",
        ),
        (
            "    - username: a\n      hash: x\n",
            "5:7: unknown field `hash`",
        ),
    ] {
        let error = load_text(&format!(
            "admin:\n  listen: 127.0.0.1:9090\n  users:\n{users}{MINIMAL}"
        ))
        .unwrap_err();
        assert!(error.contains(expected), "expected `{expected}` in {error}");
    }
}
