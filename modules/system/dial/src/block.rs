//! The `dial` block of an outbound.

use ours_api::config::Decoded;
use ours_codec::Result;
use ours_config::options::DialerOptions;
use ours_json::{Node, Value};

/// Decodes a `dial` block: `interface` and `fwmark` are sing-box's `bind_interface` and
/// `routing_mark`.
pub fn decode(node: &Node) -> Result<Decoded> {
    let members = ours_config::dial_members(node)?;
    for member in &members {
        let refused = match member.key.as_str() {
            "protect_path" => "dial: `protect_path` is not implemented yet",
            "domain_resolver" | "domain_strategy" => {
                "dial: how an outbound resolves its server is `dns.rules` with an `outbound` condition"
            }
            _ => continue,
        };
        return Err(ours_config::error(member.key_span, refused));
    }
    Decoded::of::<DialerOptions>(&Node {
        value: Value::Object(members),
        span: node.span,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::config::Blocks;
    use ours_config::dial::{RESOLVER, options};
    use ours_config::options::DomainResolveOptions;

    #[test]
    fn a_field_the_dialer_does_not_act_on_is_refused() {
        let error = decode(&ours_json::parse(br#"{"protect_path": "/run/protect.sock"}"#).unwrap())
            .err()
            .unwrap();
        assert_eq!(error.message, "dial: `protect_path` is not implemented yet");
    }

    /// Each member has one spelling, and the resolver is the DNS rules' to give.
    #[test]
    fn sing_box_names_and_the_resolver_are_refused() {
        let error = |text: &str| {
            decode(&ours_json::parse(text.as_bytes()).unwrap())
                .err()
                .unwrap()
                .message
        };
        assert_eq!(
            error(r#"{"bind_interface": "eth0"}"#),
            "`bind_interface` is `interface` here"
        );
        assert!(
            error(r#"{"domain_resolver": "local"}"#)
                .contains("`dns.rules` with an `outbound` condition")
        );
        assert!(error("5").contains("dial"));
    }

    #[test]
    fn the_block_takes_the_resolver_the_dns_rules_set() {
        let decoded = decode(
            &ours_json::parse(br#"{"interface": "eth0", "fwmark": 1, "detour": "proxy"}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(
            decoded.references.len(),
            1,
            "detour is an edge of the graph"
        );
        let mut blocks = Blocks::default();
        blocks.insert("dial", decoded);
        blocks.insert(
            RESOLVER,
            Decoded::new(DomainResolveOptions {
                server: "local".to_string(),
                ..Default::default()
            }),
        );
        let options = options(&blocks);
        assert_eq!(
            (
                options.dialer.bind_interface.as_str(),
                options.detour.as_str()
            ),
            ("eth0", "proxy")
        );
        assert_eq!(
            options
                .dialer
                .domain_resolver
                .map(|resolver| resolver.server)
                .as_deref(),
            Some("local")
        );
        assert_eq!(
            ours_config::dial::options(&Blocks::default()),
            DialerOptions::default()
        );
    }
}
