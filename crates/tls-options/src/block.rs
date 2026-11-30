//! The `tls` block of an inbound or outbound: its presence turns TLS on, the server name is `sni`,
//! and `reality`, `utls` and `ech` are blocks of their own.

use crate::{
    InboundTLSOptions, InboundTLSOptionsContainer, OutboundTLSOptions, OutboundTLSOptionsContainer,
};
use ours_api::config::{Blocks, Decoded};
use ours_codec::{Error, Result};
use ours_json::{Member, Node, Value};

/// The TLS of an outbound: its `tls` block, if any.
pub fn outbound<'a>(
    blocks: &'a Blocks,
    legacy: &OutboundTLSOptionsContainer,
) -> std::result::Result<Option<&'a OutboundTLSOptions>, String> {
    refuse_legacy(legacy.tls.is_some())?;
    Ok(blocks.get::<OutboundTLSOptions>("tls"))
}

/// The TLS of an inbound: its `tls` block, if any.
pub fn inbound<'a>(
    blocks: &'a Blocks,
    legacy: &InboundTLSOptionsContainer,
) -> std::result::Result<Option<&'a InboundTLSOptions>, String> {
    refuse_legacy(legacy.tls.is_some())?;
    Ok(blocks.get::<InboundTLSOptions>("tls"))
}

fn refuse_legacy(present: bool) -> std::result::Result<(), String> {
    if present {
        Err("tls: set it in the native configuration's `tls` block".to_string())
    } else {
        Ok(())
    }
}

pub fn decode_inbound(node: &Node) -> Result<Decoded> {
    Decoded::of::<InboundTLSOptions>(&lowered(node, true)?)
}

pub fn decode_outbound(node: &Node) -> Result<Decoded> {
    Decoded::of::<OutboundTLSOptions>(&lowered(node, false)?)
}

/// A block whose fields only mean something together.
struct Grouped {
    block: &'static str,
    /// The side that has it: `Some(true)` only a server, `Some(false)` only a client.
    side: Option<bool>,
    /// Its fields and their names in sing-box's options.
    fields: &'static [(&'static str, &'static str)],
}

const GROUPED: &[Grouped] = &[
    Grouped {
        block: "fragment",
        side: None,
        fields: &[
            ("packet", "fragment"),
            ("record", "record_fragment"),
            ("fallback_delay", "fragment_fallback_delay"),
        ],
    },
    Grouped {
        block: "ktls",
        side: None,
        fields: &[("tx", "kernel_tx"), ("rx", "kernel_rx")],
    },
    Grouped {
        block: "spoof",
        side: None,
        fields: &[("sni", "spoof"), ("method", "spoof_method")],
    },
    Grouped {
        block: "client_auth",
        side: Some(true),
        fields: &[
            ("mode", "client_authentication"),
            ("certificate", "client_certificate"),
            ("certificate_path", "client_certificate_path"),
            ("public_key_sha256", "client_certificate_public_key_sha256"),
        ],
    },
    Grouped {
        block: "client",
        side: Some(false),
        fields: &[
            ("certificate", "client_certificate"),
            ("certificate_path", "client_certificate_path"),
            ("key", "client_key"),
            ("key_path", "client_key_path"),
        ],
    },
];

/// The block in the shape of sing-box's options, which the TLS types still decode; `server` for
/// an inbound's.
pub fn lowered(node: &Node, server: bool) -> Result<Node> {
    let mut members = vec![Member::new("enabled", Value::Bool(true))];
    for field in fields(node, "tls")? {
        if let Some(grouped) = GROUPED.iter().find(|grouped| {
            grouped.block == field.key && grouped.side.is_none_or(|side| side == server)
        }) {
            let block = grouped.block;
            let Value::Object(written) = &field.value.value else {
                return Err(at(
                    field.value.span.start,
                    &format!("tls: `{block}` is a block"),
                ));
            };
            for member in written {
                let Some((_, name)) = grouped.fields.iter().find(|(key, _)| *key == member.key)
                else {
                    let expected: Vec<&str> = grouped.fields.iter().map(|(key, _)| *key).collect();
                    return Err(at(
                        member.key_span.start,
                        &ours_codec::suggest::unknown_field(
                            &format!("tls.{block}"),
                            &member.key,
                            &expected,
                        ),
                    ));
                };
                members.push(Member {
                    key: name.to_string(),
                    ..member.clone()
                });
            }
            continue;
        }
        // sing-box's flat names of the grouped fields.
        if let Some((block, (key, _))) = GROUPED
            .iter()
            .filter(|grouped| grouped.side.is_none_or(|side| side == server))
            .find_map(|grouped| {
                Some((
                    grouped.block,
                    grouped.fields.iter().find(|(_, name)| *name == field.key)?,
                ))
            })
        {
            return Err(at(
                field.key_span.start,
                &format!("tls: `{}` is `{block}.{key}`", field.key),
            ));
        }
        members.push(match field.key.as_str() {
            "sni" => Member {
                key: "server_name".to_string(),
                ..field.clone()
            },
            "server_name" => return Err(at(field.key_span.start, "tls: the server name is `sni`")),
            "reality" | "utls" | "ech" => {
                let mut inner = vec![Member::new("enabled", Value::Bool(true))];
                for member in fields(&field.value, &field.key)? {
                    inner.push(match member.key.as_str() {
                        "handshake" if field.key == "reality" => Member {
                            value: handshake(&member.value)?,
                            ..member.clone()
                        },
                        _ => member.clone(),
                    });
                }
                Member {
                    value: Node {
                        value: Value::Object(inner),
                        span: field.value.span,
                    },
                    ..field.clone()
                }
            }
            _ => field.clone(),
        });
    }
    Ok(Node {
        value: Value::Object(members),
        span: node.span,
    })
}

/// The site a REALITY server stands in for: `server: host:port`, as every address of the
/// configuration is written.
fn handshake(node: &Node) -> Result<Node> {
    let mut members = ours_config::members(node, "handshake")?;
    ours_config::split_address(&mut members, "server", "server_port", false)?;
    if !members.iter().any(|member| member.key == "server_port") {
        return Err(at(
            node.span.start,
            "reality.handshake: `server` is `host:port`",
        ));
    }
    Ok(Node {
        value: Value::Object(members),
        span: node.span,
    })
}

/// The members of a block whose presence turns it on: written without `enabled`.
fn fields<'a>(node: &'a Node, what: &str) -> Result<&'a [Member]> {
    match &node.value {
        Value::Null => Ok(&[]),
        Value::Object(members) => match members.iter().find(|member| member.key == "enabled") {
            Some(member) => Err(at(
                member.key_span.start,
                &format!("{what}: no `enabled` here: the block's presence turns it on"),
            )),
            None => Ok(members),
        },
        _ => Err(at(node.span.start, &format!("{what}: expected a block"))),
    }
}

fn at(offset: usize, message: &str) -> Error {
    Error {
        path: String::new(),
        offset: Some(offset),
        message: message.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(text: &str) -> Result<OutboundTLSOptions> {
        let decoded = decode_outbound(&ours_json::parse(text.as_bytes()).unwrap())?;
        Ok(decoded
            .value
            .downcast_ref::<OutboundTLSOptions>()
            .unwrap()
            .clone())
    }

    #[test]
    fn the_block_turns_tls_on_and_names_the_server_sni() {
        let tls = decode(r#"{"sni": "example.com", "utls": {"fingerprint": "chrome"}}"#).unwrap();
        assert!(tls.enabled && tls.server_name == "example.com");
        assert!(
            tls.utls
                .as_ref()
                .is_some_and(|utls| utls.enabled && utls.fingerprint == "chrome")
        );
        assert_eq!(
            decode(r#"{"server_name": "x"}"#).unwrap_err().message,
            "tls: the server name is `sni`"
        );
        assert!(
            decode(r#"{"enabled": true}"#)
                .unwrap_err()
                .message
                .contains("no `enabled` here")
        );
        assert!(decode("null").unwrap().enabled);
    }

    fn handshake(written: &str) -> Result<(String, u16)> {
        let text = format!(
            r#"{{"sni": "example.com", "reality": {{"private_key": "k", "handshake": {written}}}}}"#
        );
        let decoded = decode_inbound(&ours_json::parse(text.as_bytes()).unwrap())?;
        let tls = decoded.value.downcast_ref::<InboundTLSOptions>().unwrap();
        let server = &tls.reality.as_ref().unwrap().handshake.server;
        Ok((server.server.clone(), server.server_port))
    }

    /// The site a REALITY server stands in for is `host:port`, as every other address: a port
    /// written apart, or none at all, is refused instead of dialing port 0.
    #[test]
    fn the_reality_handshake_server_is_host_and_port() {
        assert_eq!(
            handshake(r#"{"server": "www.example.com:443"}"#).unwrap(),
            ("www.example.com".to_string(), 443)
        );
        assert!(
            handshake(r#"{"server": "www.example.com", "server_port": 443}"#)
                .unwrap_err()
                .message
                .contains("belongs in `server: host:port`")
        );
        assert!(
            handshake(r#"{"server": "www.example.com"}"#)
                .unwrap_err()
                .message
                .contains("`server` is `host:port`")
        );
        assert!(
            handshake(r#"{"server": ""}"#)
                .unwrap_err()
                .message
                .contains("`server` is `host:port`")
        );
    }

    /// Fields that only mean something together are written in a block of their own; sing-box's
    /// flat names say where they went.
    #[test]
    fn grouped_fields_are_blocks() {
        let tls = decode(r#"{"fragment": {"packet": true, "record": true, "fallback_delay": "300ms"}, "ktls": {"tx": true}, "spoof": {"sni": "a.example", "method": "wrong-sequence"}}"#).unwrap();
        assert!(
            tls.fragment
                && tls.record_fragment
                && tls.fragment_fallback_delay.as_nanos() == 300_000_000
        );
        assert!(tls.kernel_tx && !tls.kernel_rx);
        assert_eq!(
            (tls.spoof.as_str(), tls.spoof_method.as_str()),
            ("a.example", "wrong-sequence")
        );
        assert_eq!(
            decode(r#"{"kernel_tx": true}"#).unwrap_err().message,
            "tls: `kernel_tx` is `ktls.tx`"
        );
        assert_eq!(
            decode(r#"{"fragment": true}"#).unwrap_err().message,
            "tls: `fragment` is a block"
        );
        assert_eq!(
            decode(r#"{"spoof_method": "x"}"#).unwrap_err().message,
            "tls: `spoof_method` is `spoof.method`"
        );
        assert!(
            decode(r#"{"ktls": {"both": true}}"#)
                .unwrap_err()
                .message
                .contains("tls.ktls: unknown field `both`, expected one of: tx, rx")
        );

        let server = |text: &str| {
            decode_inbound(&ours_json::parse(text.as_bytes()).unwrap()).map(|decoded| {
                decoded
                    .value
                    .downcast_ref::<InboundTLSOptions>()
                    .unwrap()
                    .clone()
            })
        };
        let tls = server(
            r#"{"client_auth": {"mode": "require-and-verify", "certificate_path": ["ca.pem"]}}"#,
        )
        .unwrap();
        assert_eq!(tls.client_authentication.as_str(), "require-and-verify");
        assert_eq!(tls.client_certificate_path.len(), 1);
        assert_eq!(
            server(r#"{"client_authentication": "request"}"#)
                .unwrap_err()
                .message,
            "tls: `client_authentication` is `client_auth.mode`"
        );
        let tls =
            decode(r#"{"client": {"certificate_path": "c.pem", "key_path": "c.key"}}"#).unwrap();
        assert_eq!(
            (
                tls.client_certificate_path.as_str(),
                tls.client_key_path.as_str()
            ),
            ("c.pem", "c.key")
        );
        assert_eq!(
            decode(r#"{"client_key_path": "c.key"}"#)
                .unwrap_err()
                .message,
            "tls: `client_key_path` is `client.key_path`"
        );
        assert_eq!(
            server(r#"{"client_certificate_path": ["ca.pem"]}"#)
                .unwrap_err()
                .message,
            "tls: `client_certificate_path` is `client_auth.certificate_path`"
        );
    }
}
