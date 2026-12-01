//! The `direct` outbound: connects to the destination itself, looking up a domain through DNS,
//! or taking the addresses a `resolve` action found.

mod inbound;

pub use inbound::{DirectInbound, build as build_inbound};

use std::io;
use std::sync::Arc;

use ours_api::dial::Dialer;
use ours_api::{BoxFuture, Metadata, Outbound, PacketConn, Stream};
use ours_config::dial::Dialers;
use ours_config::options::DirectOutboundOptions;

pub struct DirectOutbound {
    tag: String,
    dialer: Arc<dyn Dialer>,
    /// Nothing was set of how it dials.
    plain: bool,
}

/// Its dialer: the deprecated `override_*` fields of this outbound are the dialer's, so a direct
/// outbound is the dialer and nothing else. `detour` is refused, as sing-box's direct outbound
/// does: routing a direct outbound through another outbound is what `route` is for.
pub fn build(
    tag: &str,
    options: &DirectOutboundOptions,
    default_mark: u32,
    dns: &Arc<ours_api::DnsCell>,
    dialers: &dyn Dialers,
) -> Result<Arc<dyn Outbound>, String> {
    build_with(
        tag,
        options,
        &options.dialer,
        default_mark,
        dns,
        &Default::default(),
        dialers,
    )
}

/// The entry point for a configuration being built: it resolves the dialer's `netns` through that
/// configuration's `network_namespaces`, as sing-box's `NetworkNamespaceManager.ResolvePath` does.
pub fn build_context(
    tag: &str,
    options: &DirectOutboundOptions,
    blocks: &ours_api::config::Blocks,
    cx: &ours_api::Context<'_>,
) -> Result<Arc<dyn Outbound>, String> {
    if options.proxy_protocol != 0 {
        return Err("proxy_protocol: the PROXY protocol is not supported".to_string());
    }
    let namespaces = ours_config::dial::namespaces(cx.services);
    let dialer = ours_config::dial::options(blocks);
    let dialers = ours_config::dial::dialers(cx.services)?;
    let outbound = build_with(
        tag,
        options,
        &dialer,
        cx.default_mark,
        cx.dns,
        &namespaces,
        &*dialers,
    )?;
    if let Some(cell) = outbound.host_cell() {
        cell.set(cx.host.cloned());
    }
    Ok(outbound)
}

/// The same, resolving the dialer's `netns` through the configuration's `network_namespaces`, as
/// sing-box's `NetworkNamespaceManager.ResolvePath` does.
pub fn build_with(
    tag: &str,
    options: &DirectOutboundOptions,
    dialer: &ours_config::options::DialerOptions,
    default_mark: u32,
    dns: &Arc<ours_api::DnsCell>,
    namespaces: &ours_net_sys::netns::Namespaces,
    dialers: &dyn Dialers,
) -> Result<Arc<dyn Outbound>, String> {
    if !dialer.detour.is_empty() {
        return Err("`detour` is not supported in direct context".to_string());
    }
    let mut dial =
        ours_config::dial::DialOptions::from_options_with(dialer, default_mark, namespaces)?;
    dial.socket.udp_fragment = dialer.dialer.udp_fragment.unwrap_or(true);
    if !options.override_address.is_empty() || options.override_port != 0 {
        // The config layer already refuses them: sing-box 1.13 removed them.
        return Err("override_address, override_port: deprecated, use route options".to_string());
    }
    let plain = *options == DirectOutboundOptions::default()
        && *dialer == ours_config::options::DialerOptions::default();
    Ok(Arc::new(DirectOutbound {
        tag: tag.to_string(),
        dialer: dialers.dialer(tag, dial, Some(Arc::clone(dns))),
        plain,
    }))
}

impl Outbound for DirectOutbound {
    fn kind(&self) -> &'static str {
        "direct"
    }

    fn transparent(&self) -> bool {
        self.plain
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn connect_stream<'a>(&'a self, metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        self.dialer.stream(metadata)
    }

    fn connect_packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        self.dialer.packet(metadata)
    }

    fn host_cell(&self) -> Option<&ours_api::host::HostCell> {
        Some(self.dialer.host_cell())
    }
}

/// `override: host:port`, as a rule's `options` write it.
pub fn decode_inbound(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let mut members = ours_config::listener_members(node, "inbound")?;
    ours_config::override_address(&mut members)?;
    ours_config::decode_members::<ours_config::options::DirectInboundOptions>(members, node.span)
}

pub const INBOUND: ours_api::Module = ours_api::Module {
    name: "direct-inbound",
    requires: &["dial"],
    provides: &[
        ours_api::Provide::Schema {
            name: "inbounds.direct",
            schema: |_| {
                ours_config::schema::replaced(
                    ours_config::schema::inbound::<ours_config::options::DirectInboundOptions>(),
                    &["override_address", "override_port"],
                    "override",
                    ours_config::schema::string(),
                )
            },
        },
        ours_api::Provide::Inbound {
            key: "direct",
            decode: decode_inbound,
            build: |tag, blocks, cx| build_inbound(tag, blocks.protocol()?, cx.services),
        },
    ],
};

pub const OUTBOUND: ours_api::Module = ours_api::Module {
    name: "direct-outbound",
    requires: &["dial"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "outbounds",
            key: "direct",
            blocks: &["dial"],
        },
        ours_api::Provide::Schema {
            name: "outbounds.direct",
            schema: |_| {
                ours_config::schema::outbound::<ours_config::options::DirectOutboundOptions>()
            },
        },
        ours_api::Provide::Outbound {
            key: "direct",
            decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
            build: |tag, blocks, cx| build_context(tag, blocks.protocol()?, blocks, cx),
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_direct_outbound_takes_its_namespace_from_the_configuration() {
        // `build` knows no configuration and only falls back to /var/run/netns; the entry point the
        // binary has to use resolves the tag through what the configuration declared.
        let source = br#"{"network_namespaces": [{"type": "default", "tag": "blue", "path": "/nonexistent/netns/blue"}],
                "outbounds": [{"type": "direct", "tag": "direct", "netns": "blue"}]}"#;
        let outbounds: Vec<ours_config::options::DirectOutboundOptions> =
            ours_codec::entities(source, "outbounds").unwrap();
        let namespaces: Vec<ours_mod_dial::NetworkNamespace> =
            ours_codec::section(source, "network_namespaces").unwrap();
        let direct = &outbounds[0];
        let dns = Arc::new(ours_api::DnsCell::new());
        let certificates = ours_mod_tls::Certificates::new(None).unwrap();
        let mut services = ours_api::Services::of(std::sync::Arc::clone(&certificates));
        services.insert(Arc::new(
            ours_mod_dial::network_namespaces(&namespaces).unwrap(),
        ));
        ours_config::dial::publish(&mut services, Arc::new(ours_mod_dial::Factory));
        let cx = ours_api::Context {
            default_mark: 0,
            dns: &dns,
            services: &services,
            host: None,
        };
        let mut blocks = ours_api::config::Blocks::new();
        blocks.insert(
            "dial",
            ours_api::config::Decoded::new(direct.dialer.clone()),
        );
        let error = build_context("direct", direct, &blocks, &cx).err().unwrap();
        assert!(error.contains("/nonexistent/netns/blue"), "{error}");
        // The old entry point misses it, which is why the registry line has to change.
        let error = build("direct", direct, 0, &dns, &ours_mod_dial::Factory)
            .err()
            .unwrap();
        assert!(error.contains("/var/run/netns/blue"), "{error}");
    }
}
