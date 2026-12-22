//! Building and starting an instance: which outbound is the default, and what fails before anything
//! opens.

use crate::common;

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use std::sync::LazyLock;

use ours_api::{
    BoxFuture, Dispatch, Inbound, Known, Metadata, Module, Outbound, PacketConn, Provide,
    ShardInfo, Stream,
};
use ours_kernel::{Instance, Modules, Runtime};

struct Named(String);

impl Outbound for Named {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn tag(&self) -> &str {
        &self.0
    }

    fn connect_stream<'a>(&'a self, _metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
}

static EVENTS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static STARTS: AtomicUsize = AtomicUsize::new(0);

/// Starts unless its tag is `broken`, and records what happens to it.
struct Recorded(String);

impl Inbound for Recorded {
    fn start(
        &self,
        _dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        _sockets: &ours_api::shard::Handover,
    ) -> io::Result<()> {
        STARTS.fetch_add(1, Ordering::SeqCst);
        if self.0 == "broken" && shard.index == 1 {
            return Err(io::Error::other("address in use"));
        }
        EVENTS
            .lock()
            .unwrap()
            .push(format!("start {} on {}", self.0, shard.index));
        Ok(())
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        EVENTS.lock().unwrap().push(format!("close {}", self.0));
        Box::pin(async {})
    }
}

static LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    Module {
        name: "test",
        requires: &[],
        provides: &[
            Provide::Inbound {
                key: "direct",
                decode: ours_config::listener::<ours_config::options::DirectInboundOptions>,
                build: |tag, _, _| Ok(Arc::new(Recorded(tag.to_string()))),
            },
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: |tag, _, _| Ok(Arc::new(Named(tag.to_string()))),
            },
            Provide::Outbound {
                key: "block",
                decode: ours_config::dialer::<ours_config::options::StubOptions>,
                build: |tag, _, _| Ok(Arc::new(Named(tag.to_string()))),
            },
        ],
    },
];

static MODULES: LazyLock<Modules> = LazyLock::new(|| {
    static KNOWN: &[Known] = &[Known {
        module: "socks",
        provides: &[("outbounds", "socks")],
    }];
    Modules::new(LIST).unwrap().with_known(KNOWN)
});

fn instance(text: &str) -> Result<Instance, String> {
    Instance::new(&common::options(text), &MODULES)
}

#[test]
fn unknown_and_unbuilt_types_fail_with_their_index() {
    let error = instance(
        r#"{"outbounds": [{"type": "direct"}, {"type": "socks", "server": "a", "server_port": 1}]}"#,
    );
    assert_eq!(
        error.err().unwrap(),
        "outbound `1`: outbound type `socks` is not built in (feature `socks`); available: direct, block"
    );
    let error = instance(r#"{"inbounds": [{"type": "mixed"}]}"#);
    assert_eq!(
        error.err().unwrap(),
        "inbound `0`: inbound type `mixed` is not implemented yet; available: direct"
    );
}

#[test]
fn dns_fails_in_a_build_without_it() {
    let error = instance(r#"{"dns": {"servers": [{"type": "local"}]}}"#);
    assert_eq!(error.err().unwrap(), "DNS is not built in");
    assert_eq!(
        instance(r#"{"dns": {"strategy": "ipv4_only"}}"#)
            .err()
            .unwrap(),
        "DNS is not built in"
    );
    assert!(
        instance(r#"{"dns": {}}"#).is_ok(),
        "an empty DNS section needs no implementation"
    );
}

#[test]
fn final_must_name_an_outbound() {
    let error = instance(
        r#"{"outbounds": [{"type": "direct", "tag": "out"}], "route": {"final": "proxy"}}"#,
    );
    assert_eq!(
        error.err().unwrap(),
        "`final` names `proxy`, which is no outbound or group"
    );
    assert!(instance(r#"{"outbounds": [{"type": "block", "tag": "a"}, {"type": "direct", "tag": "b"}], "route": {"final": "b"}}"#).is_ok());
    assert!(
        instance("{}").is_ok(),
        "a configuration without outbounds gets a direct one"
    );
}

#[test]
fn route_options_the_host_cannot_honor_fail_with_their_reason() {
    // The route options the host now reads are accepted; one without interfaces to choose from
    // is refused with its reason.
    for accepted in [
        r#"{"route": {"find_process": true}}"#,
        r#"{"route": {"find_neighbor": true}}"#,
        r#"{"route": {"dhcp_lease_files": ["/tmp/leases"]}}"#,
        r#"{"route": {"auto_detect_interface": true}}"#,
        r#"{"route": {"dial": {"interface": "eth0"}}}"#,
        r#"{"route": {"dial": {"interfaces": {"strategy": "default"}}}}"#,
    ] {
        assert!(instance(accepted).is_ok(), "{accepted}");
    }
    assert_eq!(
        instance(r#"{"route": {"dial": {"interfaces": {"strategy": "fallback"}}}}"#)
            .err()
            .unwrap(),
        "`auto_detect_interface` is required by `route.dial.interfaces.strategy`"
    );
}

#[test]
fn dialer_options_reach_the_dialer() {
    // The network strategy and its lists reach the dialer, which resolves them against the host.
    assert!(
        instance(r#"{"outbounds": [{"type": "direct", "interfaces": {"strategy": "default"}}]}"#)
            .is_ok()
    );
    assert!(
        instance(r#"{"outbounds": [{"type": "direct", "interfaces": {"type": "wifi"}}]}"#).is_ok()
    );
    assert!(
        instance(r#"{"outbounds": [{"type": "direct", "interfaces": {"strategy": "fallback"}}]}"#)
            .is_ok()
    );
}

#[test]
fn a_congestion_control_the_kernel_lacks_fails_the_build() {
    assert!(instance(r#"{"route": {"dial": {"tcp": {"congestion": "reno"}}}}"#).is_ok());
    let route = instance(r#"{"route": {"dial": {"tcp": {"congestion": "nosuchcc"}}}}"#)
        .err()
        .unwrap();
    assert!(
        route.starts_with("route: tcp_congestion: `nosuchcc` is not available")
            && route.contains("modprobe tcp_nosuchcc"),
        "{route}"
    );
}

#[test]
fn route_defaults_that_match_the_runtime_are_accepted() {
    // `default_mark` is on its way in, and the other defaults hold for a runtime without them.
    assert!(instance(r#"{"route": {"dial": {"fwmark": 255}}}"#).is_ok());
    assert!(
        instance(
            r#"{"route": {"dial": {"interfaces": {"strategy": "default"}, "fallback_delay": "0s"}}}"#
        )
        .is_ok()
    );
    // `prefer_go` has no cgo to switch to and is passed over quietly; the failure here is only
    // that this build has no DNS.
    let dns = instance(r#"{"dns": {"servers": [{"type": "local", "prefer_go": true}]}}"#)
        .err()
        .unwrap();
    assert_eq!(dns, "DNS is not built in");
}

#[test]
fn a_failed_start_on_any_shard_closes_the_inbounds_already_open() {
    let instance = instance(
        r#"{"inbounds": [
            {"type": "direct", "tag": "first"},
            {"type": "direct", "tag": "broken"},
            {"type": "direct", "tag": "never"}
        ]}"#,
    )
    .unwrap();
    let cpu = ours_net_sys::allowed_cpus().unwrap()[0];
    let two_shards = Runtime::new(&[cpu, cpu]).unwrap();
    let starting = instance.start(&two_shards);
    let error = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(starting)
        .unwrap_err();
    assert_eq!(error, "start inbound/direct[broken]: address in use");
    assert_eq!(
        *EVENTS.lock().unwrap(),
        [
            "start first on 0",
            "start first on 1",
            "start broken on 0",
            "close broken",
            "close first"
        ]
    );
    assert_eq!(STARTS.load(Ordering::SeqCst), 4);
}

#[test]
fn a_detour_naming_nothing_fails_the_build() {
    let error = instance(r#"{"outbounds": [{"type": "direct", "tag": "a", "detour": "typo"}]}"#)
        .err()
        .unwrap();
    assert_eq!(
        error,
        "outbound `a` names `typo`, which is no outbound or group"
    );
}

#[test]
fn an_inbound_naming_nothing_fails_the_build() {
    let error = instance(r#"{"inbounds": [{"type": "direct", "tag": "in", "detour": "typo"}], "outbounds": [{"type": "direct", "tag": "a"}]}"#).err().unwrap();
    assert_eq!(
        error,
        "inbound[in] names inbound `typo`, which is not in the configuration"
    );
}

#[test]
fn a_detour_cycle_fails_the_build_before_anything_starts() {
    let error = instance(
        r#"{"outbounds": [
            {"type": "direct", "tag": "a", "detour": "b"},
            {"type": "direct", "tag": "b", "detour": "a"}
        ]}"#,
    )
    .err()
    .unwrap();
    assert!(
        error.starts_with("circular outbound dependency: "),
        "{error}"
    );
    assert!(
        error.ends_with("a -> b -> a") || error.ends_with("b -> a -> b"),
        "{error}"
    );
}

#[test]
fn an_inbound_detour_cycle_fails_the_build() {
    let error = instance(
        r#"{"inbounds": [
            {"type": "direct", "tag": "a", "detour": "b"},
            {"type": "direct", "tag": "b", "detour": "a"}
        ], "outbounds": [{"type": "direct", "tag": "out"}]}"#,
    )
    .err()
    .unwrap();
    assert!(
        error == "circular inbound detour: a -> b -> a"
            || error == "circular inbound detour: b -> a -> b",
        "{error}"
    );
}

#[test]
fn an_inbound_that_detours_to_itself_is_a_cycle() {
    let error = instance(
        r#"{"inbounds": [{"type": "direct", "tag": "a", "detour": "a"}],
            "outbounds": [{"type": "direct", "tag": "out"}]}"#,
    )
    .err()
    .unwrap();
    assert_eq!(error, "circular inbound detour: a -> a");
}

#[test]
fn an_outbound_that_detours_through_itself_is_not_found() {
    // A tag resolves to its own outbound, which can never answer the dial; it is reported as the
    // dangling reference it is rather than as an empty dependency set.
    let error = instance(r#"{"outbounds": [{"type": "direct", "tag": "a", "detour": "a"}]}"#)
        .err()
        .unwrap();
    assert_eq!(
        error,
        "outbound `a` names `a`, which is no outbound or group"
    );
}

#[test]
fn a_deep_detour_chain_is_checked_without_recursing() {
    // The chain length is configuration-controlled; a recursive walk would overflow the stack
    // here long before it found the cycle at the end.
    let depth = 20_000;
    let mut outbounds = Vec::new();
    for index in 0..depth {
        outbounds.push(format!(
            r#"{{"type": "direct", "tag": "o{index}", "detour": "o{}"}}"#,
            index + 1
        ));
    }
    outbounds.push(format!(
        r#"{{"type": "direct", "tag": "o{depth}", "detour": "o0"}}"#
    ));
    let text = format!(r#"{{"outbounds": [{}]}}"#, outbounds.join(", "));
    let error = instance(&text).err().unwrap();
    assert!(
        error.starts_with("circular outbound dependency: "),
        "{error}"
    );
}

#[test]
fn a_detour_chain_that_ends_is_accepted() {
    let depth = 20_000;
    let mut outbounds = Vec::new();
    for index in 0..depth {
        outbounds.push(format!(
            r#"{{"type": "direct", "tag": "o{index}", "detour": "o{}"}}"#,
            index + 1
        ));
    }
    outbounds.push(format!(r#"{{"type": "direct", "tag": "o{depth}"}}"#));
    let text = format!(r#"{{"outbounds": [{}]}}"#, outbounds.join(", "));
    assert!(instance(&text).is_ok());
}

#[test]
fn an_unshare_namespace_is_refused_even_with_only_direct_outbounds() {
    // Nothing here creates namespaces, so `unshare` must fail by name even when no outbound
    // resolves a tag through it; otherwise the configuration fails later with a path error.
    let error = instance(
        r#"{"network_namespaces": [{"type": "unshare", "tag": "blue"}],
            "outbounds": [{"type": "direct", "tag": "d"}]}"#,
    )
    .err()
    .unwrap();
    assert_eq!(
        error,
        "network namespace[blue]: type unshare is not implemented yet"
    );
}

#[test]
fn a_namespace_without_a_tag_fails_the_build() {
    let error = instance(
        r#"{"network_namespaces": [{"type": "default", "path": "/proc/1/ns/net"}],
            "outbounds": [{"type": "direct", "tag": "d"}]}"#,
    )
    .err()
    .unwrap();
    assert_eq!(error, "network_namespaces[0]: missing tag");
}
