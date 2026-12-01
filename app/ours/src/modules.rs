//! The modules this binary is built with, one line each under its feature, and every module of
//! the workspace for the error a type left out of the build gets.

use std::sync::LazyLock;

use ours_api::{Known, Module};
use ours_kernel::Modules;

const LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    // Before the modules that describe parts of the schema: its part keeps its place there.
    ui::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    ours_mod_transport::MODULE,
    // Before `transport-grpc`, as while it was required by it: the schema keeps its order.
    #[cfg(feature = "transport-http")]
    ours_mod_transport_http::MODULE,
    #[cfg(feature = "transport-grpc")]
    ours_mod_transport_grpc::MODULE,
    #[cfg(feature = "transport-httpupgrade")]
    ours_mod_transport_httpupgrade::MODULE,
    #[cfg(feature = "transport-ws")]
    ours_mod_transport_ws::MODULE,
    #[cfg(feature = "transport-xhttp")]
    ours_mod_transport_xhttp::MODULE,
    #[cfg(feature = "ntp")]
    ours_mod_ntp::MODULE,
    #[cfg(any(
        feature = "mux-smux",
        feature = "mux-yamux",
        feature = "mux-h2",
        feature = "mux-xray",
        feature = "mux-brutal",
        feature = "mux-padding"
    ))]
    ours_mod_mux::MODULE,
    #[cfg(feature = "router")]
    ours_mod_router::MODULE,
    #[cfg(feature = "rule-process")]
    ours_mod_rule_process::MODULE,
    #[cfg(feature = "subscriptions")]
    ours_mod_subscriptions::MODULE,
    #[cfg(feature = "dns")]
    ours_mod_dns::MODULE,
    #[cfg(feature = "adblock")]
    ours_mod_adblock::MODULE,
    #[cfg(feature = "group")]
    ours_mod_group::MODULE,
    #[cfg(feature = "anytls-inbound")]
    ours_mod_anytls::INBOUND,
    #[cfg(feature = "anytls-outbound")]
    ours_mod_anytls::OUTBOUND,
    #[cfg(feature = "block")]
    ours_mod_block::MODULE,
    #[cfg(feature = "direct-inbound")]
    ours_mod_direct::INBOUND,
    #[cfg(feature = "direct-outbound")]
    ours_mod_direct::OUTBOUND,
    #[cfg(feature = "http-inbound")]
    ours_mod_http::INBOUND,
    #[cfg(feature = "http-outbound")]
    ours_mod_http::OUTBOUND,
    #[cfg(feature = "hysteria-inbound")]
    ours_mod_hysteria::INBOUND,
    #[cfg(feature = "hysteria-outbound")]
    ours_mod_hysteria::OUTBOUND,
    #[cfg(feature = "hysteria2-inbound")]
    ours_mod_hysteria2::INBOUND,
    #[cfg(feature = "hysteria2-outbound")]
    ours_mod_hysteria2::OUTBOUND,
    #[cfg(feature = "mtproto")]
    ours_mod_mtproto::MODULE,
    #[cfg(feature = "shadowsocks-inbound")]
    ours_mod_shadowsocks::INBOUND,
    #[cfg(feature = "shadowsocks-outbound")]
    ours_mod_shadowsocks::OUTBOUND,
    #[cfg(feature = "shadowtls-inbound")]
    ours_mod_shadowtls::INBOUND,
    #[cfg(feature = "shadowtls-outbound")]
    ours_mod_shadowtls::OUTBOUND,
    #[cfg(feature = "socks-inbound")]
    ours_mod_socks::INBOUND,
    #[cfg(feature = "socks-outbound")]
    ours_mod_socks::OUTBOUND,
    // After `socks`, as while it required it: the schema keeps its order.
    #[cfg(feature = "mixed")]
    ours_mod_mixed::MODULE,
    #[cfg(feature = "tproxy")]
    ours_mod_tproxy::MODULE,
    #[cfg(feature = "redirect")]
    ours_mod_redirect::MODULE,
    #[cfg(feature = "tun")]
    ours_mod_tun::MODULE,
    #[cfg(feature = "trojan-inbound")]
    ours_mod_trojan::INBOUND,
    #[cfg(feature = "trojan-outbound")]
    ours_mod_trojan::OUTBOUND,
    #[cfg(feature = "tuic-inbound")]
    ours_mod_tuic::INBOUND,
    #[cfg(feature = "tuic-outbound")]
    ours_mod_tuic::OUTBOUND,
    #[cfg(feature = "wireguard")]
    ours_mod_wireguard::MODULE,
    #[cfg(feature = "clients")]
    ours_mod_clients::MODULE,
    #[cfg(feature = "vless-inbound")]
    ours_mod_vless::INBOUND,
    #[cfg(feature = "vless-outbound")]
    ours_mod_vless::OUTBOUND,
];

// A feature that builds a module in without what it requires would otherwise build and fail at
// start; this way each feature and combination `tests/features.py` checks fails to compile.
const _: () = assert!(
    requires_are_listed(LIST),
    "a module requires one the build leaves out"
);

const fn requires_are_listed(list: &[Module]) -> bool {
    let mut module = 0;
    while module < list.len() {
        let requires = list[module].requires;
        let mut required = 0;
        while required < requires.len() {
            let mut listed = 0;
            while listed < list.len() && !same(list[listed].name, requires[required]) {
                listed += 1;
            }
            if listed == list.len() {
                return false;
            }
            required += 1;
        }
        module += 1;
    }
    true
}

const fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut at = 0;
    while at < a.len() {
        if a[at] != b[at] {
            return false;
        }
        at += 1;
    }
    true
}

/// Every module of the workspace, from the `MODULE` constants in its sources (`build.rs`).
const KNOWN: &[Known] = include!(concat!(env!("OUT_DIR"), "/known.rs"));

static MODULES: LazyLock<Modules> = LazyLock::new(|| {
    Modules::new(LIST)
        .unwrap_or_else(|error| panic!("the module list: {error}"))
        .with_known(KNOWN)
});

/// The features this binary is built with.
pub const ENABLED: &[&str] = &include!(concat!(env!("OUT_DIR"), "/enabled.rs"));

pub fn get() -> &'static Modules {
    &MODULES
}

/// Whether this binary has the outbound protocol `kind`.
#[cfg_attr(
    not(feature = "subscriptions"),
    allow(dead_code, reason = "only subscriptions ask which outbounds exist")
)]
pub fn has_outbound(kind: &str) -> bool {
    get().has("outbounds", kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_sound() {
        Modules::new(LIST).unwrap();
    }

    /// The binary's features, and those this build has on.
    const FEATURES: &[&str] = &include!(concat!(env!("OUT_DIR"), "/features.rs"));

    /// Every module of the workspace is either built in, with what it says it provides, or left
    /// out by a feature of its name that this build has off: a module nothing builds in fails
    /// here instead of going unnoticed.
    #[test]
    fn every_module_of_the_workspace_is_listed_or_left_out_by_its_feature() {
        for module in LIST {
            let known = KNOWN.iter().find(|known| known.module == module.name);
            let known = known.unwrap_or_else(|| {
                panic!(
                    "`{}` is listed but build.rs did not find its description",
                    module.name
                )
            });
            let provides: Vec<_> = module
                .provides
                .iter()
                .filter_map(|provide| provide.slot())
                .collect();
            assert_eq!(known.provides, provides, "module `{}`", module.name);
        }
        for known in KNOWN {
            if LIST.iter().any(|module| module.name == known.module) {
                continue;
            }
            assert!(
                FEATURES.contains(&known.module),
                "module `{}` is in no feature of the binary",
                known.module
            );
            assert!(
                !ENABLED.contains(&known.module),
                "feature `{}` is on, but its module is not listed",
                known.module
            );
        }
    }

    /// A module whose crate calls into another module's crate requires that module, so a build
    /// with the first has the second and starts it first. The reverse need not hold: a module may
    /// use another's point or service by name alone. An optional dependency counts only when its
    /// module is built in, since only then is it on.
    #[test]
    fn a_module_requires_the_modules_its_crate_depends_on() {
        const USES: &[(&str, &[(&str, bool)])] = include!(concat!(env!("OUT_DIR"), "/uses.rs"));
        for module in LIST {
            let (_, used) = USES.iter().find(|(name, _)| *name == module.name).unwrap();
            for (used, optional) in *used {
                if *optional && !LIST.iter().any(|listed| listed.name == *used) {
                    continue;
                }
                assert!(
                    module.requires.contains(used),
                    "module `{}` depends on the crate of `{used}` but does not require it",
                    module.name
                );
            }
        }
    }

    #[test]
    fn omitted_inbound_is_refused_with_the_available_types() {
        let modules = get();
        for kind in KNOWN
            .iter()
            .flat_map(|known| known.provides)
            .filter(|(point, _)| *point == "inbounds")
            .map(|(_, key)| *key)
        {
            if modules.has("inbounds", kind) {
                continue;
            }
            let yaml = format!(
                "inbounds:\n  in:\n    {kind}:\noutbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n"
            );
            let error = ours_native_config::load(&yaml, &modules.decoders())
                .expect_err("omitted inbound must fail")
                .message;
            assert!(error.contains("not built in"), "{kind}: {error}");
            assert!(error.contains("available:"), "{kind}: {error}");
        }
    }

    #[test]
    fn omitted_outbound_is_refused_with_the_available_types() {
        let modules = get();
        for kind in KNOWN
            .iter()
            .flat_map(|known| known.provides)
            .filter(|(point, _)| *point == "outbounds")
            .map(|(_, key)| *key)
        {
            // A group is written under `groups`, and there is no `block` outbound to write.
            if modules.has("outbounds", kind) || matches!(kind, "group" | "block") {
                continue;
            }
            let yaml =
                format!("outbounds:\n  out:\n    {kind}:\nroute:\n  final:\n    outbound: out\n");
            let error = ours_native_config::load(&yaml, &modules.decoders())
                .expect_err("omitted outbound must fail")
                .message;
            assert!(error.contains("not built in"), "{kind}: {error}");
            assert!(error.contains("available:"), "{kind}: {error}");
        }
    }
}
