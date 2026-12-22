//! The `mux` block: an outbound names the protocol by key (`mux: { smux: … }`, or Xray's
//! mux.cool as `mux: { xray: … }`), an inbound takes whichever the client speaks
//! (`mux: { padding: … }`). The block's value is the contract's handle, which protocols take
//! without naming this crate.

use std::sync::Arc;

use ours_api::config::Decoded;
use ours_api::mux::{MuxClient, Server};
use ours_api::{Module, Provide};
use ours_codec::Cx;
use ours_json::Node;

pub const MODULE: Module = Module {
    name: "mux",
    requires: &[],
    provides: &[
        Provide::Point("mux"),
        Provide::Schema {
            name: "mux.inbound",
            schema: inbound_schema,
        },
        Provide::Schema {
            name: "mux.outbound",
            schema: outbound_schema,
        },
        #[cfg(feature = "h2mux")]
        Provide::Block {
            block: "mux",
            key: "h2mux",
            decode: |node| outbound("h2mux", node),
        },
        #[cfg(feature = "smux")]
        Provide::Block {
            block: "mux",
            key: "smux",
            decode: |node| outbound("smux", node),
        },
        #[cfg(feature = "yamux")]
        Provide::Block {
            block: "mux",
            key: "yamux",
            decode: |node| outbound("yamux", node),
        },
        #[cfg(feature = "cool")]
        Provide::Block {
            block: "mux",
            key: "xray",
            decode: xray,
        },
        Provide::Block {
            block: "mux",
            key: "inbound",
            decode: inbound,
        },
        Provide::Extension {
            point: "mux",
            key: "smux-server",
            value: &crate::server::SESSIONS,
        },
    ],
};

/// An outbound's `mux` block.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
pub struct OutboundConfig {
    /// The block's key.
    #[config(skip)]
    pub protocol: String,
    pub max_connections: i64,
    pub min_streams: i64,
    pub max_streams: i64,
    pub padding: bool,
    pub brutal: Option<Brutal>,
}

/// An inbound's `mux` block.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
pub struct InboundConfig {
    pub padding: bool,
    pub brutal: Option<Brutal>,
}

/// TCP Brutal: present, it is on; the rates are what this side sends and receives at.
#[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
pub struct Brutal {
    pub up_mbps: i64,
    pub down_mbps: i64,
}

fn inbound_schema(_: &ours_api::config::Decoders) -> ours_json::Value {
    use ours_config::schema::{block, fields_of, with};

    with(
        fields_of::<InboundConfig>(&["brutal"]),
        &[("brutal", block(fields_of::<Brutal>(&[])))],
    )
}

#[cfg_attr(
    not(any(feature = "smux", feature = "yamux", feature = "h2mux")),
    allow(unused_variables, reason = "smux, yamux and h2mux share it")
)]
fn outbound_schema(_: &ours_api::config::Decoders) -> ours_json::Value {
    use ours_config::schema::{block, fields_of, object, with};

    let mux = || {
        with(
            fields_of::<OutboundConfig>(&["brutal"]),
            &[("brutal", block(fields_of::<Brutal>(&[])))],
        )
    };
    object(&[
        #[cfg(feature = "h2mux")]
        ("h2mux", mux()),
        #[cfg(feature = "smux")]
        ("smux", mux()),
        #[cfg(feature = "yamux")]
        ("yamux", mux()),
        #[cfg(feature = "cool")]
        (
            "xray",
            ours_config::schema::block(fields_of::<crate::xray::XrayConfig>(&[])),
        ),
    ])
}

#[cfg(any(feature = "smux", feature = "yamux", feature = "h2mux"))]
fn outbound(protocol: &str, node: &Node) -> ours_codec::Result<Decoded> {
    let config = decode_outbound(protocol, node)?;
    let mut decoded = Decoded::new(config.clone());
    decoded.value = Arc::new(ours_api::mux::Client(Arc::new(config)));
    Ok(decoded)
}

#[cfg_attr(
    not(any(feature = "smux", feature = "yamux", feature = "h2mux")),
    allow(dead_code, reason = "smux, yamux and h2mux share it")
)]
fn decode_outbound(protocol: &str, node: &Node) -> ours_codec::Result<OutboundConfig> {
    let mut config: OutboundConfig = ours_codec::decode_new(node, &mut exact())?;
    config.protocol = protocol.to_string();
    Ok(config)
}

#[cfg(feature = "cool")]
fn xray(node: &Node) -> ours_codec::Result<Decoded> {
    let config: crate::xray::XrayConfig = ours_codec::decode_new(node, &mut exact())?;
    let mut decoded = Decoded::new(config.clone());
    decoded.value = Arc::new(ours_api::mux::Client(Arc::new(config)));
    Ok(decoded)
}

fn inbound(node: &Node) -> ours_codec::Result<Decoded> {
    let config: InboundConfig = ours_codec::decode_new(node, &mut exact())?;
    let mut decoded = Decoded::new(config.clone());
    let server = config
        .server()
        .map(|server| Arc::new(server) as Arc<dyn ours_api::mux::MuxServer>);
    decoded.value = Arc::new(Server(server));
    Ok(decoded)
}

fn exact() -> Cx {
    let mut cx = Cx::new();
    cx.exact_names = true;
    cx
}

impl MuxClient for OutboundConfig {
    fn cool(&self) -> bool {
        false
    }

    fn wrap(
        &self,
        base: Arc<dyn ours_api::Outbound>,
        tcp: bool,
        udp: bool,
    ) -> Result<Arc<dyn ours_api::Outbound>, String> {
        crate::outbound::wrap(base, self, tcp, udp)
    }
}

#[cfg(feature = "cool")]
impl MuxClient for crate::xray::XrayConfig {
    fn cool(&self) -> bool {
        true
    }

    fn wrap(
        &self,
        base: Arc<dyn ours_api::Outbound>,
        tcp: bool,
        udp: bool,
    ) -> Result<Arc<dyn ours_api::Outbound>, String> {
        crate::xray::wrap(base, self, tcp, udp)
    }
}

impl OutboundConfig {
    /// The session options of the client, refusing what it cannot run.
    pub fn options(&self) -> Result<crate::Options, String> {
        let count = |value: i64| {
            usize::try_from(value)
                .map_err(|_| "multiplex: negative stream or connection limit".to_string())
        };
        Ok(crate::Options {
            enabled: true,
            protocol: self.protocol.clone(),
            max_connections: count(self.max_connections)?,
            min_streams: count(self.min_streams)?,
            max_streams: count(self.max_streams)?,
            padding: self.padding,
            brutal: self.brutal.as_ref().map(Brutal::rates).transpose()?,
        })
    }
}

impl InboundConfig {
    /// The server side of the block.
    pub fn server(&self) -> Result<crate::ServerConfig, String> {
        if self.padding && !cfg!(feature = "padding") {
            return Err("multiplex: padding is not built in".into());
        }
        if self.brutal.is_some() && !cfg!(feature = "brutal") {
            return Err("multiplex: brutal is not built in".into());
        }
        Ok(crate::ServerConfig {
            padding_required: self.padding,
            brutal: self.brutal.as_ref().map(Brutal::rates).transpose()?,
            ..Default::default()
        })
    }
}

impl Brutal {
    pub fn rates(&self) -> Result<crate::brutal::Rates, String> {
        crate::brutal::Rates::from_mbps(self.up_mbps, self.down_mbps)
    }
}

#[cfg(test)]
mod tests {
    use ours_api::mux::Client;

    use super::*;

    fn decode(key: &str, text: &str) -> Decoded {
        let node = ours_json::parse(text.as_bytes()).unwrap();
        let provide = MODULE
            .provides
            .iter()
            .find(|provide| matches!(provide, Provide::Block { key: k, .. } if *k == key))
            .unwrap();
        let Provide::Block { decode, .. } = provide else {
            unreachable!()
        };
        decode(&node).unwrap()
    }

    fn node(text: &str) -> Node {
        ours_json::parse(text.as_bytes()).unwrap()
    }

    fn client(decoded: &Decoded) -> &Client {
        decoded.value.downcast_ref::<Client>().unwrap()
    }

    fn server(decoded: &Decoded) -> &Server {
        decoded.value.downcast_ref::<Server>().unwrap()
    }

    #[test]
    fn the_protocol_is_the_key() {
        let config = decode_outbound("smux", &node(r#"{"max_streams": 8}"#)).unwrap();
        assert_eq!((config.protocol.as_str(), config.max_streams), ("smux", 8));
        assert_eq!(config.options().unwrap().protocol, "smux");
        let brutal = decode_outbound("h2mux", &node(r#"{"brutal": {"up_mbps": 10}}"#)).unwrap();
        assert_eq!(
            brutal.options().unwrap_err(),
            "brutal: invalid download speed"
        );
        let brutal = decode_outbound(
            "h2mux",
            &node(r#"{"brutal": {"up_mbps": 10, "down_mbps": 20}}"#),
        )
        .unwrap();
        let rates = brutal.options().unwrap().brutal.unwrap();
        assert_eq!((rates.send, rates.receive), (1_250_000, 2_500_000));
        let xray: crate::xray::XrayConfig = ours_codec::decode_new(
            &node(r#"{"concurrency": 4, "xudp_proxy_udp_443": "allow"}"#),
            &mut exact(),
        )
        .unwrap();
        let options = xray.options().unwrap();
        assert_eq!(
            (options.tcp, options.udp, options.udp_443),
            (Some(4), Some(16), crate::xray::Udp443::Allow)
        );
    }

    #[test]
    fn the_block_holds_the_contract_handles() {
        let smux = decode("smux", r#"{"max_streams": 8}"#);
        assert!(!client(&smux).0.cool());
        assert!(client(&decode("xray", r#"{"concurrency": 4}"#)).0.cool());
        let brutal = decode("inbound", r#"{"brutal": {"up_mbps": 1, "down_mbps": 2}}"#);
        assert!(server(&brutal).0.as_ref().unwrap().socket());
        let padding = decode("inbound", r#"{"padding": true}"#);
        assert!(!server(&padding).0.as_ref().unwrap().socket());
        let invalid = decode("inbound", r#"{"brutal": {"up_mbps": 1}}"#);
        assert_eq!(
            server(&invalid).0.as_ref().err().unwrap(),
            "brutal: invalid download speed"
        );
    }
}
