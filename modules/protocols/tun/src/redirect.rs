//! `auto_redirect`: the nftables table that redirects TCP to a local listener and marks UDP
//! and ICMP for the device's table, as sing-tun writes it on Linux (`redirect_nftables*.go`)
//! without pre-matching through nfqueue; the local routes sockets bound to an interface reach
//! the listener by; and OpenWrt's fw4 rules that let the device's traffic by.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use ours_net_info::nft::expr::{eq, ifname, load, ne, octets, ret, th_dport};
use ours_net_info::nft::{
    self, Base, Batch, Element, Expr, Hook, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, REG_1, Set,
    Verdict, ct, meta,
};
use ours_net_info::policy::{self, AF_INET, AF_INET6, FibRule, HostRoute, RuleAction};

use crate::packet::{ICMP, ICMPV6, TCP, UDP};
use crate::route::{REDIRECT_RULE_PRIORITY, range};
use crate::settings::{DnsMode, Net, Settings, masked};

pub const TABLE: &str = "ours-tun";

const PRIORITY_MANGLE: i32 = -150;
const PRIORITY_DSTNAT: i32 = -100;
const PRIORITY_FILTER: i32 = 0;
/// `IPS_DST_NAT`.
const CT_STATUS_DNAT: u32 = 1 << 5;
const MPTCP_OPTION: u8 = 30;

/// What the table is written from.
#[derive(Clone, Debug, PartialEq)]
pub struct Plan {
    pub name: String,
    pub v4: bool,
    pub v6: bool,
    pub port: u16,
    pub input_mark: u32,
    pub output_mark: u32,
    pub strict_route: bool,
    pub exclude_mptcp: bool,
    pub dns: [Option<IpAddr>; 2],
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub include_uid: Vec<(u32, u32)>,
    pub exclude_uid: Vec<(u32, u32)>,
    pub include_mac: Vec<[u8; 6]>,
    pub exclude_mac: Vec<[u8; 6]>,
    pub route_address: Vec<Net>,
    pub route_exclude_address: Vec<Net>,
    pub loopback: Vec<IpAddr>,
    /// The host's addresses as prefixes: what is never redirected.
    pub local: Vec<Net>,
}

impl Plan {
    pub fn new(settings: &Settings, name: &str, port: u16, local: Vec<Net>) -> Plan {
        let hijack = settings.dns_mode == DnsMode::Hijack;
        let dns = |v6: bool| {
            if hijack {
                settings.dns_servers(v6).first().copied()
            } else {
                None
            }
        };
        Plan {
            name: name.to_string(),
            v4: !settings.inet4.is_empty(),
            v6: !settings.inet6.is_empty(),
            port,
            input_mark: settings.input_mark,
            output_mark: settings.output_mark,
            strict_route: settings.strict_route,
            exclude_mptcp: settings.exclude_mptcp,
            dns: [dns(false), dns(true)],
            include_interface: settings.include_interface.clone(),
            exclude_interface: settings.exclude_interface.clone(),
            include_uid: settings.include_uid.clone(),
            exclude_uid: settings.exclude_uid.clone(),
            include_mac: settings.include_mac.clone(),
            exclude_mac: settings.exclude_mac.clone(),
            route_address: settings.route_address.clone(),
            route_exclude_address: settings.route_exclude_address.clone(),
            loopback: settings.loopback.clone(),
            local,
        }
    }

    fn families(&self) -> Vec<bool> {
        [(self.v4, false), (self.v6, true)]
            .into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, v6)| v6)
            .collect()
    }

    fn loopback(&self, v6: bool) -> Vec<IpAddr> {
        self.loopback
            .iter()
            .copied()
            .filter(|address| address.is_ipv6() == v6)
            .collect()
    }

    /// sing-tun's `shouldSkipOutputChain`: lo is not among the interfaces it captures.
    fn skips_output(&self) -> bool {
        (!self.include_interface.is_empty()
            && !self.include_interface.iter().any(|name| name == "lo"))
            || self.exclude_interface.iter().any(|name| name == "lo")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Nat,
    Route,
    Filter,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum At {
    Prerouting,
    Output,
}

fn family(v6: bool) -> u8 {
    if v6 { NFPROTO_IPV6 } else { NFPROTO_IPV4 }
}

fn local_set(v6: bool) -> &'static str {
    if v6 {
        "inet6_local_address_set"
    } else {
        "inet4_local_address_set"
    }
}

fn redirect_set(v6: bool) -> &'static str {
    if v6 {
        "inet6_local_redirect_address_set"
    } else {
        "inet4_local_redirect_address_set"
    }
}

fn nfproto(v6: bool) -> [Expr; 2] {
    [load(meta::NFPROTO), eq(vec![family(v6)])]
}

fn tcp() -> [Expr; 2] {
    [load(meta::L4PROTO), eq(vec![TCP])]
}

fn address_payload(v6: bool, source: bool) -> Expr {
    let (offset, len) = match (v6, source) {
        (false, true) => (12, 4),
        (false, false) => (16, 4),
        (true, true) => (8, 16),
        (true, false) => (24, 16),
    };
    Expr::Payload {
        base: Base::Network,
        offset,
        len,
        dreg: REG_1,
    }
}

fn named(set: &str, invert: bool) -> Expr {
    Expr::Lookup {
        set: set.to_string(),
        id: None,
        sreg: REG_1,
        invert,
    }
}

/// The elements of a plain interval set of addresses or of 4-byte big-endian numbers: each
/// range's start, and the value after its end flagged as an end unless it runs to the last.
fn intervals(mut ranges: Vec<(u128, u128)>, width: usize) -> Vec<Element> {
    ranges.sort();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (first, last) in ranges {
        match merged.last_mut() {
            Some(previous) if previous.1.checked_add(1).is_none_or(|next| next >= first) => {
                previous.1 = previous.1.max(last)
            }
            _ => merged.push((first, last)),
        }
    }
    let max = if width == 16 {
        u128::MAX
    } else {
        (1u128 << (width * 8)) - 1
    };
    let bytes = |value: u128| value.to_be_bytes()[16 - width..].to_vec();
    let mut elements = Vec::new();
    for (first, last) in merged {
        elements.push(Element::key(bytes(first)));
        if last < max {
            elements.push(Element {
                key: bytes(last + 1),
                end: None,
                interval_end: true,
            });
        }
    }
    elements
}

fn address_elements(nets: &[Net], v6: bool) -> Vec<Element> {
    intervals(
        nets.iter()
            .filter(|net| net.0.is_ipv6() == v6)
            .map(|net| range(*net))
            .collect(),
        if v6 { 16 } else { 4 },
    )
}

struct Writer<'a> {
    batch: &'a mut Batch,
    plan: &'a Plan,
}

impl Writer<'_> {
    fn rule(&mut self, chain: &str, expressions: &[Expr]) {
        self.batch.add_rule(NFPROTO_INET, TABLE, chain, expressions);
    }

    fn anonymous(&mut self, key_type: u32, len: u32, keys: &[Vec<u8>], invert: bool) -> Expr {
        let mut lookup = self
            .batch
            .anonymous_set(NFPROTO_INET, TABLE, key_type, len, keys);
        if let Expr::Lookup {
            invert: inverted, ..
        } = &mut lookup
        {
            *inverted = invert;
        }
        lookup
    }

    fn anonymous_intervals(
        &mut self,
        key_type: u32,
        len: u32,
        elements: &[Element],
        invert: bool,
    ) -> Expr {
        let mut lookup =
            self.batch
                .anonymous_interval_set(NFPROTO_INET, TABLE, key_type, len, elements);
        if let Expr::Lookup {
            invert: inverted, ..
        } = &mut lookup
        {
            *inverted = invert;
        }
        lookup
    }

    fn mark(&self, mark: u32) -> Vec<u8> {
        let _ = self.plan;
        mark.to_ne_bytes().to_vec()
    }

    /// `meta l4proto != { icmp, udp, ipv6-icmp } return`.
    fn not_udp_icmp_return(&mut self, chain: &str) {
        let lookup = self.anonymous(
            nft::TYPE_INET_PROTOCOL,
            1,
            &[vec![UDP], vec![ICMP], vec![ICMPV6]],
            true,
        );
        self.rule(chain, &[load(meta::L4PROTO), lookup, ret()]);
    }

    fn uid(&mut self, chain: &str, ranges: &[(u32, u32)], include: bool) {
        if ranges.is_empty() {
            return;
        }
        let ranges = crate::settings::merge(ranges.to_vec());
        if let [(single, last)] = ranges.as_slice()
            && single == last
        {
            let compare = if include {
                ne(single.to_ne_bytes().to_vec())
            } else {
                eq(single.to_ne_bytes().to_vec())
            };
            self.rule(chain, &[load(meta::SKUID), compare, Expr::Counter, ret()]);
            return;
        }
        // The register holds the uid in host order; an interval set compares big-endian keys.
        let elements = intervals(
            ranges
                .iter()
                .map(|(start, end)| (u128::from(*start), u128::from(*end)))
                .collect(),
            4,
        );
        let lookup = self.anonymous_intervals(nft::TYPE_UID, 4, &elements, include);
        let swap = Expr::HostToNetwork {
            sreg: REG_1,
            dreg: REG_1,
            len: 4,
            size: 4,
        };
        self.rule(
            chain,
            &[load(meta::SKUID), swap, lookup, Expr::Counter, ret()],
        );
    }

    fn interfaces(&mut self, chain: &str, names: &[String], include: bool) {
        match names {
            [] => {}
            [single] => {
                let compare = if include {
                    ne(ifname(single))
                } else {
                    eq(ifname(single))
                };
                self.rule(chain, &[load(meta::IIFNAME), compare, ret()]);
            }
            names => {
                let keys: Vec<Vec<u8>> = names.iter().map(|name| ifname(name)).collect();
                let lookup = self.anonymous(nft::TYPE_IFNAME, 16, &keys, include);
                self.rule(chain, &[load(meta::IIFNAME), lookup, ret()]);
            }
        }
    }

    fn macs(&mut self, chain: &str, macs: &[[u8; 6]], include: bool) {
        if macs.is_empty() {
            return;
        }
        if include {
            // ARPHRD_ETHER: only Ethernet frames have a source MAC there.
            self.rule(
                chain,
                &[load(meta::IIFTYPE), ne(1u16.to_ne_bytes().to_vec()), ret()],
            );
        }
        let source = Expr::Payload {
            base: Base::Link,
            offset: 6,
            len: 6,
            dreg: REG_1,
        };
        if let [single] = macs {
            let compare = if include {
                ne(single.to_vec())
            } else {
                eq(single.to_vec())
            };
            self.rule(chain, &[source, compare, ret()]);
        } else {
            let keys: Vec<Vec<u8>> = macs.iter().map(|mac| mac.to_vec()).collect();
            let lookup = self.anonymous(nft::TYPE_ETHERADDR, 6, &keys, include);
            self.rule(chain, &[source, lookup, ret()]);
        }
    }

    /// `ip daddr [!=] { … } return` for the configured route addresses of a family.
    fn static_destinations(&mut self, chain: &str, nets: &[Net], v6: bool, invert: bool) {
        if !nets.iter().any(|net| net.0.is_ipv6() == v6) {
            return;
        }
        let elements = address_elements(nets, v6);
        let (key_type, len) = if v6 {
            (nft::TYPE_IP6ADDR, 16)
        } else {
            (nft::TYPE_IPADDR, 4)
        };
        let lookup = self.anonymous_intervals(key_type, len, &elements, invert);
        let mut expressions = nfproto(v6).to_vec();
        expressions.extend([address_payload(v6, false), lookup, Expr::Counter, ret()]);
        self.rule(chain, &expressions);
    }

    fn dns_hijack(&mut self, chain: &str, kind: Kind, at: At) {
        for v6 in self.plan.families() {
            let Some(server) = self.plan.dns[usize::from(v6)] else {
                continue;
            };
            let protocols =
                self.anonymous(nft::TYPE_INET_PROTOCOL, 1, &[vec![TCP], vec![UDP]], false);
            let mut expressions = nfproto(v6).to_vec();
            match at {
                // A DNAT of what is sent to lo would not leave it.
                At::Output => expressions.extend([load(meta::OIFNAME), ne(ifname("lo"))]),
                At::Prerouting => {
                    expressions.extend([address_payload(v6, true), named(local_set(v6), false)])
                }
            }
            expressions.extend([
                load(meta::L4PROTO),
                protocols,
                th_dport(),
                eq(53u16.to_be_bytes().to_vec()),
                Expr::Counter,
            ]);
            if kind == Kind::Nat {
                expressions.extend([
                    Expr::Immediate {
                        dreg: REG_1,
                        data: octets(server),
                    },
                    Expr::Dnat {
                        family: family(v6),
                        address: REG_1,
                    },
                ]);
            } else {
                expressions.push(ret());
            }
            self.rule(chain, &expressions);
        }
    }

    /// sing-tun's `nftablesCreateExcludeRules`.
    fn excludes(&mut self, chain: &str, kind: Kind, at: At) {
        let plan = self.plan;
        if at == At::Output && kind != Kind::Filter {
            if kind == Kind::Route {
                self.not_udp_icmp_return(chain);
            }
            self.rule(
                chain,
                &[
                    load(meta::MARK),
                    eq(self.mark(plan.output_mark)),
                    Expr::Counter,
                    ret(),
                ],
            );
            if kind == Kind::Route {
                self.rule(
                    chain,
                    &[
                        Expr::Ct {
                            key: ct::MARK,
                            dreg: REG_1,
                        },
                        eq(self.mark(plan.output_mark)),
                        Expr::Counter,
                        ret(),
                    ],
                );
            }
        }
        match at {
            At::Prerouting => {
                self.rule(chain, &[load(meta::IIFNAME), eq(ifname(&plan.name)), ret()]);
                self.interfaces(chain, &plan.include_interface, true);
                self.interfaces(chain, &plan.exclude_interface, false);
                self.macs(chain, &plan.include_mac, true);
                self.macs(chain, &plan.exclude_mac, false);
            }
            At::Output => {
                self.uid(chain, &plan.include_uid, true);
                self.uid(chain, &plan.exclude_uid, false);
            }
        }
        for v6 in [false, true] {
            self.static_destinations(chain, &plan.route_address, v6, true);
        }
        for v6 in [false, true] {
            self.static_destinations(chain, &plan.route_exclude_address, v6, false);
        }
        if kind != Kind::Route {
            self.dns_hijack(chain, kind, at);
        }
        for v6 in plan.families() {
            let mut expressions = nfproto(v6).to_vec();
            expressions.extend([
                address_payload(v6, false),
                named(local_set(v6), false),
                Expr::Counter,
                ret(),
            ]);
            self.rule(chain, &expressions);
        }
        if kind == Kind::Nat || plan.exclude_mptcp {
            let verdict = if plan.exclude_mptcp {
                Verdict::Return
            } else {
                Verdict::Drop
            };
            let mut expressions = tcp().to_vec();
            expressions.extend([
                Expr::TcpOptionPresent {
                    kind: MPTCP_OPTION,
                    dreg: REG_1,
                },
                eq(vec![1]),
                Expr::Counter,
                Expr::Verdict(verdict),
            ]);
            self.rule(chain, &expressions);
        }
    }

    /// With one family under `strict_route`, the other is unreachable.
    fn unreachable(&mut self, chain: &str) {
        let plan = self.plan;
        if (plan.v4 && plan.v6) || !plan.strict_route {
            return;
        }
        let mut expressions = nfproto(plan.v4).to_vec();
        expressions.extend([
            Expr::Counter,
            Expr::Reject {
                tcp: false,
                code: 0,
            },
        ]);
        self.rule(chain, &expressions);
    }

    fn redirect(&mut self, chain: &str) {
        let plan = self.plan;
        let redirect = [
            tcp()[0].clone(),
            tcp()[1].clone(),
            Expr::Counter,
            Expr::Immediate {
                dreg: REG_1,
                data: plan.port.to_be_bytes().to_vec(),
            },
            Expr::Redirect { port: REG_1 },
            ret(),
        ];
        if plan.loopback.is_empty() {
            let mut expressions = match (plan.v4, plan.v6) {
                (true, false) => nfproto(false).to_vec(),
                (false, true) => nfproto(true).to_vec(),
                _ => Vec::new(),
            };
            expressions.extend(redirect);
            self.rule(chain, &expressions);
            return;
        }
        for v6 in plan.families() {
            let mut expressions = nfproto(v6).to_vec();
            if !plan.loopback(v6).is_empty() {
                expressions.extend([address_payload(v6, false), named(redirect_set(v6), true)]);
            }
            expressions.extend(redirect.iter().cloned());
            self.rule(chain, &expressions);
        }
    }

    /// `meta mark set <input> ct mark set meta mark return`.
    fn input_mark(&mut self, chain: &str) {
        let mark = self.mark(self.plan.input_mark);
        self.rule(
            chain,
            &[
                Expr::Immediate {
                    dreg: REG_1,
                    data: mark,
                },
                Expr::MetaSet {
                    key: meta::MARK,
                    sreg: REG_1,
                },
                load(meta::MARK),
                Expr::CtSet {
                    key: ct::MARK,
                    sreg: REG_1,
                },
                Expr::Counter,
                ret(),
            ],
        );
    }

    /// Marks TCP to a `loopback_address` for the device, where the stack sends it back.
    fn loopback_reroute(&mut self, chain: &str, at: At) {
        let plan = self.plan;
        let mark = self.mark(plan.input_mark);
        for v6 in plan.families() {
            if plan.loopback(v6).is_empty() {
                continue;
            }
            let mut expressions = tcp().to_vec();
            expressions.extend([load(meta::MARK), ne(mark.clone())]);
            expressions.extend(nfproto(v6));
            expressions.extend([address_payload(v6, false), named(redirect_set(v6), false)]);
            expressions.extend([
                Expr::Immediate {
                    dreg: REG_1,
                    data: mark.clone(),
                },
                Expr::MetaSet {
                    key: meta::MARK,
                    sreg: REG_1,
                },
            ]);
            if at == At::Output {
                expressions.extend([
                    load(meta::MARK),
                    Expr::CtSet {
                        key: ct::MARK,
                        sreg: REG_1,
                    },
                ]);
            }
            expressions.push(Expr::Counter);
            self.rule(chain, &expressions);
        }
    }
}

fn sets(batch: &mut Batch, plan: &Plan) {
    for v6 in plan.families() {
        let (key_type, len) = if v6 {
            (nft::TYPE_IP6ADDR, 16)
        } else {
            (nft::TYPE_IPADDR, 4)
        };
        batch.add_set(
            NFPROTO_INET,
            TABLE,
            &Set {
                name: local_set(v6).to_string(),
                key_type,
                fields: vec![len],
                interval: true,
            },
        );
        batch.add_elements(
            NFPROTO_INET,
            TABLE,
            local_set(v6),
            &address_elements(&plan.local, v6),
        );
    }
    for v6 in plan.families() {
        let loopback = plan.loopback(v6);
        if loopback.is_empty() {
            continue;
        }
        let (key_type, len) = if v6 {
            (nft::TYPE_IP6ADDR, 16)
        } else {
            (nft::TYPE_IPADDR, 4)
        };
        batch.add_set(
            NFPROTO_INET,
            TABLE,
            &Set {
                name: redirect_set(v6).to_string(),
                key_type,
                fields: vec![len],
                interval: false,
            },
        );
        let elements: Vec<Element> = loopback
            .iter()
            .map(|address| Element::key(octets(*address)))
            .collect();
        batch.add_elements(NFPROTO_INET, TABLE, redirect_set(v6), &elements);
    }
}

fn chain(batch: &mut Batch, name: &str, kind: &'static str, hook: u32, priority: i32) {
    batch.add_chain(
        NFPROTO_INET,
        TABLE,
        name,
        Some(&Hook {
            kind,
            hook,
            priority,
        }),
    );
}

/// The whole table, replacing whatever has its name.
pub fn table(plan: &Plan) -> Batch {
    let mut batch = Batch::new();
    batch.add_table(NFPROTO_INET, TABLE);
    batch.delete_table(NFPROTO_INET, TABLE);
    batch.add_table(NFPROTO_INET, TABLE);
    sets(&mut batch, plan);
    let has_loopback = !plan.loopback.is_empty();
    if !plan.skips_output() {
        chain(
            &mut batch,
            "output",
            "nat",
            nft::NF_INET_LOCAL_OUT,
            PRIORITY_MANGLE,
        );
        let mut writer = Writer {
            batch: &mut batch,
            plan,
        };
        writer.excludes("output", Kind::Nat, At::Output);
        writer.unreachable("output");
        writer.redirect("output");
        if has_loopback {
            chain(
                &mut batch,
                "output_route",
                "route",
                nft::NF_INET_LOCAL_OUT,
                PRIORITY_MANGLE,
            );
            Writer {
                batch: &mut batch,
                plan,
            }
            .loopback_reroute("output_route", At::Output);
        }
        chain(
            &mut batch,
            "output_udp_icmp",
            "route",
            nft::NF_INET_LOCAL_OUT,
            PRIORITY_MANGLE,
        );
        let mut writer = Writer {
            batch: &mut batch,
            plan,
        };
        writer.excludes("output_udp_icmp", Kind::Route, At::Output);
        writer.unreachable("output_udp_icmp");
        writer.input_mark("output_udp_icmp");
    }
    chain(
        &mut batch,
        "input",
        "filter",
        nft::NF_INET_LOCAL_IN,
        PRIORITY_FILTER,
    );
    let mut expressions = tcp().to_vec();
    expressions.extend([
        th_dport(),
        eq(plan.port.to_be_bytes().to_vec()),
        Expr::Ct {
            key: ct::STATUS,
            dreg: REG_1,
        },
        Expr::Bitwise {
            sreg: REG_1,
            dreg: REG_1,
            mask: CT_STATUS_DNAT.to_ne_bytes().to_vec(),
            xor: vec![0; 4],
        },
        eq(vec![0; 4]),
        Expr::Counter,
        Expr::Reject { tcp: true, code: 0 },
    ]);
    batch.add_rule(NFPROTO_INET, TABLE, "input", &expressions);
    chain(
        &mut batch,
        "prerouting",
        "nat",
        nft::NF_INET_PRE_ROUTING,
        PRIORITY_DSTNAT + 1,
    );
    let mut writer = Writer {
        batch: &mut batch,
        plan,
    };
    writer.excludes("prerouting", Kind::Nat, At::Prerouting);
    writer.unreachable("prerouting");
    writer.redirect("prerouting");
    writer.input_mark("prerouting");
    if has_loopback {
        chain(
            &mut batch,
            "prerouting_filter",
            "filter",
            nft::NF_INET_PRE_ROUTING,
            PRIORITY_DSTNAT + 1,
        );
        Writer {
            batch: &mut batch,
            plan,
        }
        .loopback_reroute("prerouting_filter", At::Prerouting);
    }
    chain(
        &mut batch,
        "prerouting_udp_icmp",
        "filter",
        nft::NF_INET_PRE_ROUTING,
        PRIORITY_DSTNAT + 2,
    );
    let mut writer = Writer {
        batch: &mut batch,
        plan,
    };
    writer.not_udp_icmp_return("prerouting_udp_icmp");
    let tun = ifname(&plan.name);
    let (input, output) = (
        plan.input_mark.to_ne_bytes().to_vec(),
        plan.output_mark.to_ne_bytes().to_vec(),
    );
    writer.rule(
        "prerouting_udp_icmp",
        &[load(meta::IIFNAME), eq(tun.clone()), Expr::Counter, ret()],
    );
    writer.rule(
        "prerouting_udp_icmp",
        &[
            load(meta::IIFNAME),
            ne(tun),
            Expr::Ct {
                key: ct::MARK,
                dreg: REG_1,
            },
            eq(input.clone()),
            Expr::MetaSet {
                key: meta::MARK,
                sreg: REG_1,
            },
            Expr::Counter,
        ],
    );
    writer.rule(
        "prerouting_udp_icmp",
        &[
            Expr::Ct {
                key: ct::MARK,
                dreg: REG_1,
            },
            ne(input),
            Expr::Immediate {
                dreg: REG_1,
                data: output,
            },
            Expr::MetaSet {
                key: meta::MARK,
                sreg: REG_1,
            },
            load(meta::MARK),
            Expr::CtSet {
                key: ct::MARK,
                sreg: REG_1,
            },
            Expr::Counter,
        ],
    );
    batch
}

/// The local address sets with new contents.
pub fn update_local(plan: &Plan) -> Batch {
    let mut batch = Batch::new();
    for v6 in plan.families() {
        batch.flush_set(NFPROTO_INET, TABLE, local_set(v6));
        batch.add_elements(
            NFPROTO_INET,
            TABLE,
            local_set(v6),
            &address_elements(&plan.local, v6),
        );
    }
    batch
}

/// The addresses of the host the table never redirects: lo's and every global unicast one, as
/// their prefixes.
pub fn local_prefixes() -> io::Result<Vec<Net>> {
    let links = ours_net_info::netlink::links()?;
    let lo: Vec<u32> = links
        .iter()
        .filter(|link| link.name == "lo")
        .map(|link| link.index)
        .collect();
    let mut prefixes: Vec<Net> = ours_net_info::netlink::indexed_prefixes()?
        .into_iter()
        .filter(|(index, address, _)| {
            lo.contains(index) || crate::packet::is_global_unicast(*address)
        })
        .map(|(_, address, prefix)| masked((address, prefix)))
        .collect();
    prefixes.sort();
    prefixes.dedup();
    Ok(prefixes)
}

pub fn write(batch: &Batch) -> io::Result<()> {
    batch.send()
}

/// Deletes the table if it is there.
pub fn delete_table() -> io::Result<()> {
    let mut batch = Batch::new();
    batch.add_table(NFPROTO_INET, TABLE);
    batch.delete_table(NFPROTO_INET, TABLE);
    batch.send()
}

/// Deletes what `auto_redirect` of a process that died left: the table, and the rule and local
/// routes of a table only [`free_table`] picks. With `left`, only when the table is there: its
/// rule's table could be sing-tun's otherwise, which picks tables at random too.
pub fn clean(left: bool) -> io::Result<()> {
    // The table and rules steer traffic: they go first, whatever fw4 says after.
    let steering = clean_steering(left);
    // The file is on flash and outlives a power cut that took the table with it.
    let file = openwrt("", true);
    steering.and(file.map(drop))
}

fn clean_steering(left: bool) -> io::Result<()> {
    if !nft::delete_table_if_present(NFPROTO_INET, TABLE)? && left {
        return Ok(());
    }
    let links = ours_net_info::netlink::links()?;
    for (family, localhost) in [
        (AF_INET, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        (AF_INET6, IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
    ] {
        for (priority, table) in policy::rule_tables(family)? {
            if priority != REDIRECT_RULE_PRIORITY || table & 0xf000_0000 != 0x1000_0000 {
                continue;
            }
            policy::delete_fib_rule(&FibRule::new(family, priority, RuleAction::Table(table)))?;
            for link in &links {
                let _ = policy::delete_host_route(&HostRoute {
                    destination: localhost,
                    table,
                    device: link.index,
                });
            }
        }
    }
    Ok(())
}

/// The local routes of every interface but lo and the device: a socket bound to one reaches the
/// redirect listener at 127.0.0.1 or ::1 by them.
#[derive(Debug, Default)]
pub struct Routes {
    pub table: u32,
    pub routes: Vec<HostRoute>,
    pub families: Vec<u8>,
}

fn wanted_routes(table: u32, device: &str, v4: bool, v6: bool) -> io::Result<Vec<HostRoute>> {
    let links = ours_net_info::netlink::links()?;
    let prefixes = ours_net_info::netlink::indexed_prefixes()?;
    let mut routes = Vec::new();
    for link in links
        .iter()
        .filter(|link| link.up && link.name != "lo" && link.name != device)
    {
        let has = |want_v6: bool| {
            prefixes
                .iter()
                .any(|(index, address, _)| *index == link.index && address.is_ipv6() == want_v6)
        };
        if v4 && has(false) {
            routes.push(HostRoute {
                destination: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                table,
                device: link.index,
            });
        }
        if v6 && has(true) {
            routes.push(HostRoute {
                destination: IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                table,
                device: link.index,
            });
        }
    }
    Ok(routes)
}

impl Routes {
    pub fn apply(table: u32, device: &str, v4: bool, v6: bool) -> io::Result<Routes> {
        let families: Vec<u8> = [(v4, AF_INET), (v6, AF_INET6)]
            .into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, family)| family)
            .collect();
        let mut applied = Routes {
            table,
            routes: Vec::new(),
            families,
        };
        let written = applied.reconcile(device, v4, v6).and_then(|()| {
            applied.families.iter().try_for_each(|&family| {
                policy::add_fib_rule(&FibRule::new(
                    family,
                    REDIRECT_RULE_PRIORITY,
                    RuleAction::Table(table),
                ))
            })
        });
        if let Err(error) = written {
            applied.remove();
            return Err(error);
        }
        Ok(applied)
    }

    /// Brings the routes in line with the interfaces there are now.
    pub fn reconcile(&mut self, device: &str, v4: bool, v6: bool) -> io::Result<()> {
        let wanted = wanted_routes(self.table, device, v4, v6)?;
        for gone in self.routes.iter().filter(|route| !wanted.contains(route)) {
            let _ = policy::delete_host_route(gone);
        }
        self.routes.retain(|route| wanted.contains(route));
        // Each route is kept as soon as it is written, so a failure halfway is undone whole.
        for route in wanted {
            policy::add_host_route(&route)?;
            if !self.routes.contains(&route) {
                self.routes.push(route);
            }
        }
        Ok(())
    }

    pub fn remove(&self) {
        for &family in &self.families {
            let _ = policy::delete_fib_rule(&FibRule::new(
                family,
                REDIRECT_RULE_PRIORITY,
                RuleAction::Table(self.table),
            ));
        }
        for route in &self.routes {
            let _ = policy::delete_host_route(route);
        }
    }
}

/// A table for the local routes that holds no route yet.
#[expect(clippy::disallowed_methods, reason = "a seed, not a time")]
pub fn free_table(avoid: u32) -> io::Result<u32> {
    let used: Vec<u32> = ours_net_info::netlink::routes()?
        .iter()
        .map(|route| route.table)
        .collect();
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |since| since.as_nanos() as u32);
    let mut table = 0x1000_0000 | (seed & 0x0fff_ffff);
    while used.contains(&table) || table == avoid {
        table += 1;
    }
    Ok(table)
}

const FW4_DIR: &str = "/etc/nftables.d";

fn fw4() -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join("fw4"))
        .find(|candidate| candidate.is_file())
}

/// OpenWrt's firewall drops what it does not know of: rules in its include directory let the
/// device's traffic by (sing-tun's `configureOpenWRTFirewall4`). Nothing happens elsewhere.
pub fn openwrt(device: &str, remove: bool) -> io::Result<bool> {
    let Some(fw4) = fw4() else { return Ok(false) };
    if !Path::new(FW4_DIR).is_dir() {
        return Ok(false);
    }
    let path = Path::new(FW4_DIR).join(format!("0-{TABLE}-auto-redirect.nft"));
    if remove {
        if !path.exists() {
            return Ok(false);
        }
        std::fs::remove_file(&path)?;
    } else {
        // nft interprets quoted strings and treats a trailing `*` as an interface wildcard.
        if !device
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "OpenWrt auto_redirect requires an interface name with letters, digits, underscores, dots or hyphens",
            ));
        }
        let accept = format!(
            "\tiifname \"{device}\" counter accept comment \"!{TABLE}: Accept traffic from tun\"\n\toifname \"{device}\" counter accept comment \"!{TABLE}: Accept traffic from tun\"\n"
        );
        let rules = format!(
            "chain input {{\n\ttype filter hook input priority filter; policy accept;\n{accept}}}\nchain forward {{\n\ttype filter hook forward priority filter; policy accept;\n{accept}}}\n"
        );
        std::fs::write(&path, rules)?;
    }
    let output = std::process::Command::new(fw4).arg("reload").output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "fw4 reload: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(true)
}

/// The address the redirect listener binds: every address of the families the device has.
pub fn listen_address(v6: bool) -> SocketAddr {
    if v6 {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
    }
}
