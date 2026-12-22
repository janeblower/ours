mod bench_cost;
mod dns_fakeip_label;
#[cfg(all(
    feature = "rule-conditions",
    feature = "rule-dns",
    feature = "rule-set-inline"
))]
mod dns_live;
mod dns_reload;
#[cfg(feature = "rule-conditions")]
mod dns_router;
#[cfg(feature = "rule-conditions")]
mod dns_rules;
#[cfg(feature = "rule-conditions")]
mod live;
mod references;
#[cfg(all(
    feature = "rule-conditions",
    feature = "rule-set-remote",
    feature = "rule-set-binary"
))]
mod remote_rule_sets;
#[cfg(all(
    feature = "rule-conditions",
    feature = "rule-set-local",
    feature = "rule-set-binary"
))]
mod rule_set_files;
#[cfg(all(
    feature = "rule-conditions",
    feature = "rule-set-inline",
    feature = "rule-set-local",
    feature = "rule-set-remote",
    feature = "rule-set-binary"
))]
mod rule_set_updates;
#[cfg(all(
    feature = "rule-conditions",
    feature = "rule-set-inline",
    feature = "rule-set-local",
    feature = "rule-set-binary"
))]
mod rule_sets;
#[cfg(feature = "rule-conditions")]
mod rules;
