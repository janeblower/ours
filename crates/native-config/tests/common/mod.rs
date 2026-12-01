//! What the loader tests share: the decoders of the blocks modules own, and of every sing-box
//! inbound and outbound type, so that the loader is tested apart from what a binary is built with.

/// Every option type these tests decode with, in one place.
#[allow(unused_imports, reason = "not every test file names a type")]
pub mod option {
    pub use ours_config::options::*;
    pub use ours_mod_anytls::options::*;
    pub use ours_mod_http::options::*;
    pub use ours_mod_hysteria::options::*;
    pub use ours_mod_hysteria2::options::*;
    pub use ours_mod_shadowsocks::options::*;
    pub use ours_mod_shadowtls::options::*;
    pub use ours_mod_socks::options::*;
    pub use ours_mod_trojan::options::*;
    pub use ours_mod_tuic::options::*;
    pub use ours_mod_vless::options::*;
    pub use ours_proto::http::options::*;
    pub use ours_proto::socks::options::*;
    pub use ours_tls_options::*;
}

#[allow(dead_code, reason = "not every test file reads the view")]
pub mod view;

/// The modules of the protocols, for what each says of itself in the schema; the tests decode
/// the protocols' blocks with the option types alone.
const PROTOCOLS: [ours_api::Module; 23] = [
    ours_mod_direct::INBOUND,
    ours_mod_direct::OUTBOUND,
    ours_mod_socks::INBOUND,
    ours_mod_socks::OUTBOUND,
    ours_mod_http::INBOUND,
    ours_mod_http::OUTBOUND,
    ours_mod_mixed::MODULE,
    ours_mod_vless::INBOUND,
    ours_mod_vless::OUTBOUND,
    ours_mod_shadowsocks::INBOUND,
    ours_mod_shadowsocks::OUTBOUND,
    ours_mod_trojan::INBOUND,
    ours_mod_trojan::OUTBOUND,
    ours_mod_anytls::INBOUND,
    ours_mod_anytls::OUTBOUND,
    ours_mod_hysteria::INBOUND,
    ours_mod_hysteria::OUTBOUND,
    ours_mod_hysteria2::INBOUND,
    ours_mod_hysteria2::OUTBOUND,
    ours_mod_tuic::INBOUND,
    ours_mod_tuic::OUTBOUND,
    ours_mod_shadowtls::INBOUND,
    ours_mod_shadowtls::OUTBOUND,
];

pub fn decoders() -> ours_native_config::Decoders {
    decoders_of(true)
}

/// The same with or without the module of the process conditions.
pub fn decoders_of(process: bool) -> ours_native_config::Decoders {
    const WITHOUT: ours_api::Module = ours_api::Module {
        name: "rule-process",
        requires: &[],
        provides: &[],
    };
    let known = if process {
        Vec::new()
    } else {
        vec![
            ("conditions", "process_name", "rule-process"),
            ("conditions", "user_id", "rule-process"),
        ]
    };
    let modules = [
        if process {
            ours_mod_rule_process::MODULE
        } else {
            WITHOUT
        },
        ours_mod_tls::MODULE,
        ours_mod_dial::MODULE,
        ours_mod_mux::MODULE,
        ours_mod_transport::MODULE,
        ours_mod_transport_grpc::MODULE,
        ours_mod_transport_http::MODULE,
        ours_mod_transport_httpupgrade::MODULE,
        ours_mod_transport_ws::MODULE,
        ours_mod_transport_xhttp::MODULE,
        ours_mod_tproxy::MODULE,
        ours_mod_group::MODULE,
        ours_mod_shadowtls::INBOUND,
        ours_mod_shadowtls::OUTBOUND,
        ours_mod_router::MODULE,
        ours_mod_dns::MODULE,
        ours_mod_ntp::MODULE,
        ours_mod_cache::MODULE,
        ours_mod_subscriptions::MODULE,
    ];
    let mut entries: Vec<(&'static str, &'static str, ours_api::config::BlockDecoder)> = modules
        .iter()
        .flat_map(|module| module.provides)
        .filter_map(|provide| match provide {
            ours_api::Provide::Block { block, key, decode } => Some((*block, *key, *decode)),
            ours_api::Provide::Inbound { key, decode, .. } => Some(("inbounds", *key, *decode)),
            ours_api::Provide::Outbound { key, decode, .. } => Some(("outbounds", *key, *decode)),
            _ => None,
        })
        .collect();
    let generic: [(&'static str, &'static str, ours_api::config::BlockDecoder); 25] = [
        ("inbounds", "direct", ours_mod_direct::decode_inbound),
        (
            "inbounds",
            "socks",
            ours_config::listener::<option::SocksInboundOptions>,
        ),
        (
            "inbounds",
            "http",
            ours_config::listener::<option::HTTPMixedInboundOptions>,
        ),
        (
            "inbounds",
            "mixed",
            ours_config::listener::<option::HTTPMixedInboundOptions>,
        ),
        (
            "inbounds",
            "vless",
            ours_config::listener::<option::VLESSInboundOptions>,
        ),
        (
            "inbounds",
            "shadowsocks",
            ours_config::listener::<option::ShadowsocksInboundOptions>,
        ),
        ("inbounds", "trojan", ours_mod_trojan::decode_inbound),
        (
            "inbounds",
            "shadowtls",
            ours_config::listener::<option::ShadowTLSInboundOptions>,
        ),
        (
            "inbounds",
            "anytls",
            ours_config::listener::<option::AnyTLSInboundOptions>,
        ),
        ("inbounds", "hysteria", ours_mod_hysteria::decode_inbound),
        ("inbounds", "tuic", ours_mod_tuic::decode_inbound),
        ("inbounds", "hysteria2", ours_mod_hysteria2::decode_inbound),
        (
            "outbounds",
            "direct",
            ours_config::dialer::<option::DirectOutboundOptions>,
        ),
        (
            "outbounds",
            "block",
            ours_config::dialer::<option::StubOptions>,
        ),
        (
            "outbounds",
            "dns",
            ours_config::dialer::<option::StubOptions>,
        ),
        (
            "outbounds",
            "socks",
            ours_config::dialer::<option::SOCKSOutboundOptions>,
        ),
        (
            "outbounds",
            "http",
            ours_config::dialer::<option::HTTPOutboundOptions>,
        ),
        ("outbounds", "vless", ours_mod_vless::decode_outbound),
        (
            "outbounds",
            "shadowsocks",
            ours_mod_shadowsocks::decode_outbound,
        ),
        (
            "outbounds",
            "trojan",
            ours_config::dialer::<option::TrojanOutboundOptions>,
        ),
        (
            "outbounds",
            "shadowtls",
            ours_config::dialer::<option::ShadowTLSOutboundOptions>,
        ),
        ("outbounds", "anytls", ours_mod_anytls::decode_outbound),
        ("outbounds", "hysteria", ours_mod_hysteria::decode_outbound),
        ("outbounds", "tuic", ours_mod_tuic::decode_outbound),
        (
            "outbounds",
            "hysteria2",
            ours_mod_hysteria2::decode_outbound,
        ),
    ];
    for entry in generic {
        if !entries
            .iter()
            .any(|(section, kind, _)| (*section, *kind) == (entry.0, entry.1))
        {
            entries.push(entry);
        }
    }
    let extensions = modules
        .iter()
        .flat_map(|module| module.provides)
        .filter_map(ours_api::Provide::extension)
        .collect();
    let sections = modules
        .iter()
        .flat_map(|module| module.provides)
        .filter_map(|provide| match provide {
            ours_api::Provide::Section { key, kind, decode } => Some((*key, *kind, *decode)),
            _ => None,
        })
        .collect();
    let rule_sets = modules
        .iter()
        .flat_map(|module| module.provides)
        .filter_map(|provide| match provide {
            ours_api::Provide::RuleSet { key, decode } => Some((*key, *decode)),
            _ => None,
        })
        .collect();
    ours_kernel::modules::own(ours_native_config::Decoders::new(entries, known))
        .with_extensions(extensions)
        .with_sections(sections)
        .with_rule_sets(rule_sets)
        .with_checks(
            modules
                .iter()
                .flat_map(|module| module.provides)
                .filter_map(|provide| {
                    if let ours_api::Provide::Check(check) = provide {
                        Some(*check)
                    } else {
                        None
                    }
                })
                .collect(),
        )
        .with_sources(
            modules
                .iter()
                .flat_map(|module| module.provides)
                .filter_map(|provide| match provide {
                    ours_api::Provide::Source { section, expand } => Some((*section, *expand)),
                    _ => None,
                })
                .collect(),
        )
        .with_schemas(
            modules
                .iter()
                .chain(&PROTOCOLS)
                .flat_map(|module| module.provides)
                .filter_map(|provide| match provide {
                    ours_api::Provide::Schema { name, schema } => Some((*name, *schema)),
                    _ => None,
                })
                .collect(),
        )
}
