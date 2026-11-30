//! A reload keeps the running DNS only while nothing it was built from changed: a rule-set its
//! rules name is part of it, an outbound nothing in it names is not.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};

use ours_api::{Destination, Dns, Metadata, Network, Outbounds, Plan, RuleSet, unavailable};
use ours_api::{Module, Provide};
use ours_kernel::{Instance, Modules, Runtime};
use ours_mod_dns::message::TYPE_A;
use ours_mod_dns::{Message, Name, Question};

fn dns(
    sections: &ours_api::config::Blocks,
    outbounds: &Outbounds<'_>,
    rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
    previous: Option<&Arc<dyn Dns>>,
    plan: &Plan,
    context: &ours_api::DnsContext,
) -> Result<Arc<dyn Dns>, String> {
    ours_mod_dns::module::build_with_sections(
        sections,
        outbounds,
        rule_sets,
        previous,
        plan,
        ours_mod_router::compile_dns,
        context,
    )
}

const REGISTRY_OUTBOUND: ours_api::module::OutboundFactory =
    |tag, blocks, cx| match blocks.kind().unwrap_or_default() {
        "direct" => ours_mod_direct::build(
            tag,
            blocks.protocol()?,
            cx.default_mark,
            cx.dns,
            &ours_mod_dial::Factory,
        ),
        other => Err(unavailable("outbound", other, &["direct"])),
    };
static REGISTRY_LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    ours_mod_router::MODULE,
    Module {
        name: "test",
        requires: &[],
        provides: &[
            Provide::Outbound {
                key: "direct",
                decode: ours_config::dialer::<ours_config::options::DirectOutboundOptions>,
                build: REGISTRY_OUTBOUND,
            },
            Provide::Dns(dns),
            ours_api::Provide::Section {
                key: "dns",
                kind: None,
                decode: ours_mod_dns::syntax::section,
            },
        ],
    },
];
static REGISTRY: LazyLock<Modules> = LazyLock::new(|| Modules::new(REGISTRY_LIST).unwrap());

/// Names in the rule-set `listed` are answered by `a` (192.0.2.1), the rest by `b` (192.0.2.2).
fn config(listed: &str, extra_outbound: bool) -> ours_api::config::Config {
    let extra = if extra_outbound {
        r#", "spare": {"direct": null}"#
    } else {
        ""
    };
    let text = format!(
        r#"{{"outbounds": {{"direct": {{"direct": null}}{extra}}},
            "rule_sets": {{"listed": {{"inline": [{{"domain": "{listed}"}}]}}}},
            "dns": {{"upstreams": {{"a": {{"hosts": {{"predefined": {{"x.example": "192.0.2.1", "y.example": "192.0.2.1"}}}}}},
                                    "b": {{"hosts": {{"predefined": {{"x.example": "192.0.2.2", "y.example": "192.0.2.2"}}}}}}}},
                     "rules": [{{"match": {{"rule_set": "listed"}}, "to": {{"upstream": "a"}}}}],
                     "final": {{"upstream": "b"}}}},
            "route": {{"final": {{"outbound": "direct"}}}}}}"#
    );
    ours_testkit::config(text.as_bytes(), &REGISTRY.decoders())
}

async fn answer(instance: &Instance, name: &str) -> Vec<IpAddr> {
    let query = Message::query(Question::new(Name::parse(name).unwrap(), TYPE_A)).write();
    let metadata = Metadata::new(
        "in".into(),
        "test",
        Network::Udp,
        "192.0.2.200:1000".parse().unwrap(),
        Destination::Socket("10.0.0.1:53".parse().unwrap()),
    );
    let reply = instance
        .dns()
        .exchange(&query, &metadata, true)
        .await
        .unwrap();
    Message::parse(&reply).unwrap().addresses()
}

#[tokio::test]
async fn a_changed_rule_set_rebuilds_the_dns_and_an_unrelated_change_keeps_it() {
    let runtime = Runtime::new(&[]).unwrap();
    let mut instance = Instance::new(&config("x.example", false), &REGISTRY).unwrap();
    instance.start(&runtime).await.unwrap();
    let (a, b) = (IpAddr::from([192, 0, 2, 1]), IpAddr::from([192, 0, 2, 2]));
    assert_eq!(
        (
            answer(&instance, "x.example").await,
            answer(&instance, "y.example").await
        ),
        (vec![a], vec![b])
    );

    let running = Arc::clone(instance.dns());
    instance
        .reload(&config("x.example", true), &REGISTRY, &runtime)
        .await
        .unwrap();
    assert!(
        Arc::ptr_eq(&running, instance.dns()),
        "an outbound the DNS does not name leaves it running"
    );

    instance
        .reload(&config("y.example", true), &REGISTRY, &runtime)
        .await
        .unwrap();
    assert!(
        !Arc::ptr_eq(&running, instance.dns()),
        "a rule-set the DNS rules name is part of the DNS"
    );
    assert_eq!(
        (
            answer(&instance, "x.example").await,
            answer(&instance, "y.example").await
        ),
        (vec![b], vec![a]),
        "the rules see the new rule-set"
    );
}
