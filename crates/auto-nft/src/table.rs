//! The table `inet ours`: what it holds, written as nf_tables batches.
//!
//! The decision is made on a flow's first packet and kept in its `ct mark`; every later packet
//! of a captured flow takes the first rule of `prerouting`, every other one returns at the
//! second. A first packet is looked up once, in `@capture4` or `@capture6`, whose elements are
//! `source . destination . protocol . port` ranges.

use std::net::IpAddr;

use crate::nft::expr::{eq, ifname, load, octets, ret, th_dport};
use crate::nft::{
    self, Base, Batch, Expr, Hook, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, REG_1, REG_2,
    REG32_00, Set, Verdict, ct, meta,
};

pub const TABLE: &str = "ours";

const TCP: u8 = 6;
const UDP: u8 = 17;
const DNS_PORT: u16 = 53;
/// `NF_IP_PRI_MANGLE`: before fw4's own chains, and after conntrack.
const PRIORITY_MANGLE: i32 = -150;
/// Just before fw4's `dstnat`, so its port forwards do not take DNS first.
const PRIORITY_DNS: i32 = -101;
const RTN_LOCAL: u32 = 2;

/// What the table is built for, apart from the set elements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub interfaces: Vec<String>,
    /// The tproxy inbound's port.
    pub port: u16,
    pub router: bool,
    /// Where DNS on port 53 from the interfaces is redirected; `None` leaves it alone.
    pub dns_port: Option<u16>,
    /// Where the router's own DNS to `127.0.0.1` and `::1` is, with `router`.
    pub router_dns_port: Option<u16>,
    /// Source ranges never captured, as (first, last).
    pub exclude: Vec<(IpAddr, IpAddr)>,
    /// The capture bits, under `mask`.
    pub mark: u32,
    pub mask: u32,
    pub route_table: u32,
}

impl Plan {
    /// The bit the proxy's own sockets carry: the lowest one of the mask outside the capture
    /// bits.
    pub fn own_mark(&self) -> u32 {
        (self.mask & !self.mark).isolate_lowest_one()
    }

    /// What the router's own captured flows carry: unlike a forwarded flow's mark, the source
    /// check rule does not take them to the main table.
    pub fn router_mark(&self) -> u32 {
        self.mark | self.own_mark()
    }
}

/// One element of `@capture4`/`@capture6`: ranges, first to last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Element {
    pub source: (IpAddr, IpAddr),
    pub destination: (IpAddr, IpAddr),
    pub protocol: u8,
    pub ports: (u16, u16),
}

impl Element {
    /// Whether a flow falls in the element.
    pub fn contains(&self, source: IpAddr, destination: IpAddr, protocol: u8, port: u16) -> bool {
        let within = |(first, last): (IpAddr, IpAddr), address: IpAddr| match (first, last, address)
        {
            (IpAddr::V4(first), IpAddr::V4(last), IpAddr::V4(address)) => {
                (first..=last).contains(&address)
            }
            (IpAddr::V6(first), IpAddr::V6(last), IpAddr::V6(address)) => {
                (first..=last).contains(&address)
            }
            _ => false,
        };
        self.protocol == protocol
            && (self.ports.0..=self.ports.1).contains(&port)
            && within(self.destination, destination)
            && within(self.source, source)
    }
}

/// A concatenated key: each member padded to four bytes.
fn concat(fields: &[&[u8]]) -> Vec<u8> {
    let mut key = Vec::new();
    for field in fields {
        key.extend_from_slice(field);
        key.resize(key.len().next_multiple_of(4), 0);
    }
    key
}

fn capture_element(element: &Element) -> nft::Element {
    let key = concat(&[
        &octets(element.source.0),
        &octets(element.destination.0),
        &[element.protocol],
        &element.ports.0.to_be_bytes(),
    ]);
    let end = concat(&[
        &octets(element.source.1),
        &octets(element.destination.1),
        &[element.protocol],
        &element.ports.1.to_be_bytes(),
    ]);
    nft::Element {
        key,
        end: Some(end),
        interval_end: false,
    }
}

/// The elements of a plain interval set: each range's start, and the address after its end
/// flagged as an end unless it runs to the last address.
fn interval_elements(ranges: &[(IpAddr, IpAddr)], v4: bool) -> Vec<nft::Element> {
    let value = |address: IpAddr| match address {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    };
    let mut ranges: Vec<(u128, u128)> = ranges
        .iter()
        .filter(|(first, _)| first.is_ipv4() == v4)
        .map(|&(first, last)| (value(first), value(last)))
        .collect();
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
    let max = if v4 { u128::from(u32::MAX) } else { u128::MAX };
    let bytes = |value: u128| {
        if v4 {
            (value as u32).to_be_bytes().to_vec()
        } else {
            value.to_be_bytes().to_vec()
        }
    };
    let mut elements = Vec::new();
    for (first, last) in merged {
        elements.push(nft::Element::key(bytes(first)));
        if last < max {
            elements.push(nft::Element {
                key: bytes(last + 1),
                end: None,
                interval_end: true,
            });
        }
    }
    elements
}

fn and(mask: u32, xor: u32) -> Expr {
    Expr::Bitwise {
        sreg: REG_1,
        dreg: REG_1,
        mask: mask.to_ne_bytes().to_vec(),
        xor: xor.to_ne_bytes().to_vec(),
    }
}

fn l4proto(protocol: u8) -> [Expr; 2] {
    [load(meta::L4PROTO), eq(vec![protocol])]
}

fn nfproto(family: u8) -> [Expr; 2] {
    [load(meta::NFPROTO), eq(vec![family])]
}

/// `ct mark & bits == bits`, or with `exact` `ct mark & mask == bits`.
fn ct_mark(mask: u32, bits: u32) -> Vec<Expr> {
    vec![
        Expr::Ct {
            key: ct::MARK,
            dreg: REG_1,
        },
        and(mask, 0),
        eq(bits.to_ne_bytes().to_vec()),
    ]
}

/// `<what> set <what> & ~mask | bits`.
fn set_mark(ct_side: bool, mask: u32, bits: u32) -> Vec<Expr> {
    let (get, put) = if ct_side {
        (
            Expr::Ct {
                key: ct::MARK,
                dreg: REG_1,
            },
            Expr::CtSet {
                key: ct::MARK,
                sreg: REG_1,
            },
        )
    } else {
        (
            Expr::Meta {
                key: meta::MARK,
                dreg: REG_1,
            },
            Expr::MetaSet {
                key: meta::MARK,
                sreg: REG_1,
            },
        )
    };
    vec![get, and(!mask, bits), put]
}

fn not_new() -> Vec<Expr> {
    vec![
        Expr::Ct {
            key: ct::STATE,
            dreg: REG_1,
        },
        and(ct::NEW, 0),
        eq(0u32.to_ne_bytes().to_vec()),
        ret(),
    ]
}

fn port(port: u16) -> Expr {
    Expr::Immediate {
        dreg: REG_1,
        data: port.to_be_bytes().to_vec(),
    }
}

/// `ip saddr . ip daddr . meta l4proto . th dport @capture<n> goto <chain>`.
fn capture_lookup(v4: bool, chain: &str) -> Vec<Expr> {
    let (family, set, address, source, destination, registers) = if v4 {
        (
            NFPROTO_IPV4,
            "capture4",
            4,
            12,
            16,
            (REG_1, REG32_00 + 1, REG32_00 + 2, REG32_00 + 3),
        )
    } else {
        (
            NFPROTO_IPV6,
            "capture6",
            16,
            8,
            24,
            (REG_1, REG_2, REG32_00 + 8, REG32_00 + 9),
        )
    };
    let mut expressions = nfproto(family).to_vec();
    expressions.extend([
        Expr::Payload {
            base: Base::Network,
            offset: source,
            len: address,
            dreg: registers.0,
        },
        Expr::Payload {
            base: Base::Network,
            offset: destination,
            len: address,
            dreg: registers.1,
        },
        Expr::Meta {
            key: meta::L4PROTO,
            dreg: registers.2,
        },
        Expr::Payload {
            base: Base::Transport,
            offset: 2,
            len: 2,
            dreg: registers.3,
        },
        Expr::Lookup {
            set: set.to_string(),
            id: None,
            sreg: REG_1,
            invert: false,
        },
        Expr::Verdict(Verdict::Goto(chain.to_string())),
    ]);
    expressions
}

/// `ip saddr @exclude4 return`, and the same for IPv6.
fn exclude_returns(batch: &mut Batch, chain: &str) {
    for (family, set, offset, len) in [
        (NFPROTO_IPV4, "exclude4", 12, 4),
        (NFPROTO_IPV6, "exclude6", 8, 16),
    ] {
        let mut expressions = nfproto(family).to_vec();
        expressions.extend([
            Expr::Payload {
                base: Base::Network,
                offset,
                len,
                dreg: REG_1,
            },
            Expr::Lookup {
                set: set.to_string(),
                id: None,
                sreg: REG_1,
                invert: false,
            },
            ret(),
        ]);
        batch.add_rule(NFPROTO_INET, TABLE, chain, &expressions);
    }
}

fn interfaces_return(batch: &mut Batch, chain: &str) {
    batch.add_rule(
        NFPROTO_INET,
        TABLE,
        chain,
        &[
            load(meta::IIFNAME),
            Expr::Lookup {
                set: "interfaces".into(),
                id: None,
                sreg: REG_1,
                invert: true,
            },
            ret(),
        ],
    );
}

/// `meta l4proto != { tcp, udp } return`.
fn other_protocols_return(batch: &mut Batch, chain: &str) {
    let mut lookup = batch.anonymous_set(
        NFPROTO_INET,
        TABLE,
        nft::TYPE_INET_PROTOCOL,
        1,
        &[vec![TCP], vec![UDP]],
    );
    if let Expr::Lookup { invert, .. } = &mut lookup {
        *invert = true;
    }
    batch.add_rule(
        NFPROTO_INET,
        TABLE,
        chain,
        &[load(meta::L4PROTO), lookup, ret()],
    );
}

fn local_return(batch: &mut Batch, chain: &str) {
    batch.add_rule(
        NFPROTO_INET,
        TABLE,
        chain,
        &[
            Expr::FibDaddrType { dreg: REG_1 },
            eq(RTN_LOCAL.to_ne_bytes().to_vec()),
            ret(),
        ],
    );
}

fn dns_return(batch: &mut Batch, chain: &str) {
    batch.add_rule(
        NFPROTO_INET,
        TABLE,
        chain,
        &[th_dport(), eq(DNS_PORT.to_be_bytes().to_vec()), ret()],
    );
}

fn sets(batch: &mut Batch, plan: &Plan) {
    use nft::{
        TYPE_INET_PROTOCOL as PROTO, TYPE_INET_SERVICE as SERVICE, TYPE_IP6ADDR as V6,
        TYPE_IPADDR as V4,
    };
    let sets = [
        Set {
            name: "interfaces".into(),
            key_type: nft::TYPE_IFNAME,
            fields: vec![16],
            interval: false,
        },
        Set {
            name: "exclude4".into(),
            key_type: V4,
            fields: vec![4],
            interval: true,
        },
        Set {
            name: "exclude6".into(),
            key_type: V6,
            fields: vec![16],
            interval: true,
        },
        Set {
            name: "capture4".into(),
            key_type: nft::concat_type(&[V4, V4, PROTO, SERVICE]),
            fields: vec![4, 4, 1, 2],
            interval: true,
        },
        Set {
            name: "capture6".into(),
            key_type: nft::concat_type(&[V6, V6, PROTO, SERVICE]),
            fields: vec![16, 16, 1, 2],
            interval: true,
        },
    ];
    for set in &sets {
        batch.add_set(NFPROTO_INET, TABLE, set);
    }
    let interfaces: Vec<nft::Element> = plan
        .interfaces
        .iter()
        .map(|name| nft::Element::key(ifname(name)))
        .collect();
    batch.add_elements(NFPROTO_INET, TABLE, "interfaces", &interfaces);
    batch.add_elements(
        NFPROTO_INET,
        TABLE,
        "exclude4",
        &interval_elements(&plan.exclude, true),
    );
    batch.add_elements(
        NFPROTO_INET,
        TABLE,
        "exclude6",
        &interval_elements(&plan.exclude, false),
    );
}

fn capture_elements(batch: &mut Batch, elements: &[Element]) {
    for (set, v4) in [("capture4", true), ("capture6", false)] {
        let mut chosen: Vec<&Element> = elements
            .iter()
            .filter(|element| element.destination.0.is_ipv4() == v4)
            .collect();
        chosen.sort();
        chosen.dedup();
        let encoded: Vec<nft::Element> = chosen.into_iter().map(capture_element).collect();
        batch.add_elements(NFPROTO_INET, TABLE, set, &encoded);
    }
}

/// Deletes the table if it is there: adding it first makes the delete always find one.
pub fn delete(batch: &mut Batch) {
    batch.add_table(NFPROTO_INET, TABLE);
    batch.delete_table(NFPROTO_INET, TABLE);
}

/// The batch that replaces whatever table there is with the plan's, holding `elements`.
pub fn create(plan: &Plan, elements: &[Element]) -> Batch {
    let mut batch = Batch::new();
    delete(&mut batch);
    batch.add_table(NFPROTO_INET, TABLE);
    sets(&mut batch, plan);
    capture_elements(&mut batch, elements);

    let prerouting = Hook {
        kind: "filter",
        hook: nft::NF_INET_PRE_ROUTING,
        priority: PRIORITY_MANGLE,
    };
    batch.add_chain(NFPROTO_INET, TABLE, "prerouting", Some(&prerouting));
    batch.add_chain(NFPROTO_INET, TABLE, "capture", None);
    // A captured flow's later packets, and the router's own coming back over lo. Only the
    // original direction: the proxy's answers to the router come back over lo too.
    for protocol in [TCP, UDP] {
        let mut expressions = vec![
            Expr::Ct {
                key: ct::DIRECTION,
                dreg: REG_1,
            },
            eq(vec![0]),
        ];
        expressions.extend(ct_mark(plan.mark, plan.mark));
        expressions.extend(l4proto(protocol));
        expressions.extend([
            load(meta::MARK),
            and(!plan.mark, plan.mark),
            Expr::MetaSet {
                key: meta::MARK,
                sreg: REG_1,
            },
        ]);
        expressions.extend([port(plan.port), Expr::Tproxy { port: REG_1 }]);
        batch.add_rule(NFPROTO_INET, TABLE, "prerouting", &expressions);
    }
    batch.add_rule(NFPROTO_INET, TABLE, "prerouting", &not_new());
    other_protocols_return(&mut batch, "prerouting");
    interfaces_return(&mut batch, "prerouting");
    exclude_returns(&mut batch, "prerouting");
    local_return(&mut batch, "prerouting");
    if plan.dns_port.is_some() {
        dns_return(&mut batch, "prerouting");
    }
    for v4 in [true, false] {
        batch.add_rule(
            NFPROTO_INET,
            TABLE,
            "prerouting",
            &capture_lookup(v4, "capture"),
        );
    }
    batch.add_rule(
        NFPROTO_INET,
        TABLE,
        "capture",
        &set_mark(true, plan.mask, plan.mark),
    );
    for protocol in [TCP, UDP] {
        let mut expressions = l4proto(protocol).to_vec();
        expressions.extend(set_mark(false, plan.mask, plan.mark));
        expressions.extend([Expr::Counter, port(plan.port), Expr::Tproxy { port: REG_1 }]);
        batch.add_rule(NFPROTO_INET, TABLE, "capture", &expressions);
    }

    if plan.router {
        let router = plan.router_mark();
        let output = Hook {
            kind: "route",
            hook: nft::NF_INET_LOCAL_OUT,
            priority: PRIORITY_MANGLE,
        };
        batch.add_chain(NFPROTO_INET, TABLE, "output", Some(&output));
        batch.add_chain(NFPROTO_INET, TABLE, "capture_router", None);
        // Policy routing reads the mark of each packet, not of the flow.
        let mut restore = vec![
            Expr::Ct {
                key: ct::DIRECTION,
                dreg: REG_1,
            },
            eq(vec![0]),
        ];
        restore.extend(ct_mark(plan.mask, router));
        restore.extend(set_mark(false, plan.mask, router));
        batch.add_rule(NFPROTO_INET, TABLE, "output", &restore);
        batch.add_rule(NFPROTO_INET, TABLE, "output", &not_new());
        batch.add_rule(
            NFPROTO_INET,
            TABLE,
            "output",
            &[
                load(meta::MARK),
                and(plan.mask, 0),
                eq(plan.own_mark().to_ne_bytes().to_vec()),
                ret(),
            ],
        );
        other_protocols_return(&mut batch, "output");
        local_return(&mut batch, "output");
        dns_return(&mut batch, "output");
        for v4 in [true, false] {
            batch.add_rule(
                NFPROTO_INET,
                TABLE,
                "output",
                &capture_lookup(v4, "capture_router"),
            );
        }
        batch.add_rule(
            NFPROTO_INET,
            TABLE,
            "capture_router",
            &set_mark(true, plan.mask, router),
        );
        let mut expressions = set_mark(false, plan.mask, router);
        expressions.push(Expr::Counter);
        batch.add_rule(NFPROTO_INET, TABLE, "capture_router", &expressions);
    }

    if let Some(dns_port) = plan.dns_port {
        let hook = Hook {
            kind: "nat",
            hook: nft::NF_INET_PRE_ROUTING,
            priority: PRIORITY_DNS,
        };
        batch.add_chain(NFPROTO_INET, TABLE, "dns", Some(&hook));
        interfaces_return(&mut batch, "dns");
        exclude_returns(&mut batch, "dns");
        for protocol in [UDP, TCP] {
            let mut expressions = l4proto(protocol).to_vec();
            expressions.extend([
                th_dport(),
                eq(DNS_PORT.to_be_bytes().to_vec()),
                port(dns_port),
                Expr::Redirect { port: REG_1 },
            ]);
            batch.add_rule(NFPROTO_INET, TABLE, "dns", &expressions);
        }
    }
    if let Some(dns_port) = plan.router_dns_port.filter(|_| plan.router) {
        let hook = Hook {
            kind: "nat",
            hook: nft::NF_INET_LOCAL_OUT,
            priority: PRIORITY_DNS,
        };
        batch.add_chain(NFPROTO_INET, TABLE, "dns_output", Some(&hook));
        batch.add_rule(
            NFPROTO_INET,
            TABLE,
            "dns_output",
            &[
                load(meta::MARK),
                and(plan.mask, 0),
                eq(plan.own_mark().to_ne_bytes().to_vec()),
                ret(),
            ],
        );
        for (family, offset, loopback) in [
            (NFPROTO_IPV4, 16, vec![127, 0, 0, 1]),
            (
                NFPROTO_IPV6,
                24,
                std::net::Ipv6Addr::LOCALHOST.octets().to_vec(),
            ),
        ] {
            for protocol in [UDP, TCP] {
                let mut expressions = nfproto(family).to_vec();
                let len = u32::try_from(loopback.len()).unwrap_or(4);
                expressions.extend([
                    Expr::Payload {
                        base: Base::Network,
                        offset,
                        len,
                        dreg: REG_1,
                    },
                    eq(loopback.clone()),
                ]);
                expressions.extend(l4proto(protocol));
                expressions.extend([
                    th_dport(),
                    eq(DNS_PORT.to_be_bytes().to_vec()),
                    port(dns_port),
                    Expr::Redirect { port: REG_1 },
                ]);
                batch.add_rule(NFPROTO_INET, TABLE, "dns_output", &expressions);
            }
        }
    }
    batch
}

/// The batch that makes `@capture4` and `@capture6` hold `elements` instead of what they held.
pub fn replace_elements(elements: &[Element]) -> Batch {
    let mut batch = Batch::new();
    batch.flush_set(NFPROTO_INET, TABLE, "capture4");
    batch.flush_set(NFPROTO_INET, TABLE, "capture6");
    capture_elements(&mut batch, elements);
    batch
}
