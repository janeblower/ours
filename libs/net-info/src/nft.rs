//! nf_tables messages: tables, chains, sets and their elements, and rules built from
//! expressions, sent as one `NFNL_MSG_BATCH_BEGIN … END` batch that the kernel applies whole or
//! not at all.
//!
//! Layouts and numbers are the kernel's (`include/uapi/linux/netfilter/nf_tables.h`). Numeric
//! attributes are big-endian; register data is in the order the kernel loads it, so a mark is
//! in host order and a port in network order.

use std::io;

use crate::request::{Attributes, Message, NLM_F_ACK, NLM_F_CREATE, Socket};

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NLM_F_APPEND: u16 = 0x800;

const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;
const NFT_MSG_NEWSET: u16 = 9;
const NFT_MSG_NEWSETELEM: u16 = 12;
const NFT_MSG_DELSETELEM: u16 = 14;

pub const NFPROTO_UNSPEC: u8 = 0;
pub const NFPROTO_INET: u8 = 1;
pub const NFPROTO_IPV4: u8 = 2;
pub const NFPROTO_IPV6: u8 = 10;

const NFTA_TABLE_NAME: u16 = 1;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;

const NFTA_SET_TABLE: u16 = 1;
const NFTA_SET_NAME: u16 = 2;
const NFTA_SET_FLAGS: u16 = 3;
const NFTA_SET_KEY_TYPE: u16 = 4;
const NFTA_SET_KEY_LEN: u16 = 5;
const NFTA_SET_DESC: u16 = 9;
const NFTA_SET_ID: u16 = 10;
const NFTA_SET_USERDATA: u16 = 13;
/// `nft`'s own note on a set: the byte order its keys print in.
const NFTNL_UDATA_SET_KEYBYTEORDER: u8 = 0;
const BYTEORDER_HOST_ENDIAN: u32 = 1;
const BYTEORDER_BIG_ENDIAN: u32 = 2;
const NFTA_SET_DESC_CONCAT: u16 = 2;
const NFTA_SET_FIELD_LEN: u16 = 1;
const NFT_SET_ANONYMOUS: u32 = 0x1;
const NFT_SET_CONSTANT: u32 = 0x2;
const NFT_SET_INTERVAL: u32 = 0x4;
const NFT_SET_CONCAT: u32 = 0x80;

const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
const NFTA_SET_ELEM_LIST_SET_ID: u16 = 4;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_FLAGS: u16 = 3;
const NFTA_SET_ELEM_KEY_END: u16 = 10;
const NFT_SET_ELEM_INTERVAL_END: u32 = 0x1;

const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;
const NFTA_VERDICT_CHAIN: u16 = 2;

/// Above it a set's elements go in another message: an attribute holds at most 64 KiB.
const ELEMENTS_PER_MESSAGE: usize = 48 * 1024;

pub const NF_INET_PRE_ROUTING: u32 = 0;
pub const NF_INET_LOCAL_IN: u32 = 1;
pub const NF_INET_LOCAL_OUT: u32 = 3;
pub const NF_ACCEPT: u32 = 1;

/// nftables' own type numbers, which `nft list` prints sets by.
pub const TYPE_IPADDR: u32 = 7;
pub const TYPE_IP6ADDR: u32 = 8;
pub const TYPE_INET_PROTOCOL: u32 = 12;
pub const TYPE_INET_SERVICE: u32 = 13;
pub const TYPE_ETHERADDR: u32 = 9;
pub const TYPE_UID: u32 = 24;
pub const TYPE_IFNAME: u32 = 41;
const TYPE_BITS: u32 = 6;

/// Registers: the verdict, the 16-byte ones and the 4-byte ones over the same storage.
pub const REG_1: u32 = 1;
pub const REG_2: u32 = 2;
pub const REG32_00: u32 = 8;

/// The expressions rules are written with, each loading into or comparing register 1.
pub mod expr {
    use std::net::IpAddr;

    use super::{Base, Cmp, Expr, REG_1, Verdict};

    pub fn load(key: u32) -> Expr {
        Expr::Meta { key, dreg: REG_1 }
    }

    pub fn cmp(op: Cmp, data: Vec<u8>) -> Expr {
        Expr::Cmp {
            sreg: REG_1,
            op,
            data,
        }
    }

    pub fn eq(data: Vec<u8>) -> Expr {
        cmp(Cmp::Eq, data)
    }

    pub fn ne(data: Vec<u8>) -> Expr {
        cmp(Cmp::Neq, data)
    }

    pub fn payload(base: Base, offset: u32, len: u32) -> Expr {
        Expr::Payload {
            base,
            offset,
            len,
            dreg: REG_1,
        }
    }

    /// The destination port of TCP or UDP.
    pub fn th_dport() -> Expr {
        payload(Base::Transport, 2, 2)
    }

    pub fn ret() -> Expr {
        Expr::Verdict(Verdict::Return)
    }

    /// An interface name as `iifname` and `oifname` compare it: padded to `IFNAMSIZ`.
    pub fn ifname(name: &str) -> Vec<u8> {
        let mut bytes = name.as_bytes().to_vec();
        bytes.resize(16, 0);
        bytes
    }

    pub fn octets(address: IpAddr) -> Vec<u8> {
        match address {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        }
    }
}

pub mod meta {
    pub const MARK: u32 = 3;
    pub const IIFNAME: u32 = 6;
    pub const OIFNAME: u32 = 7;
    pub const IIFTYPE: u32 = 8;
    pub const SKUID: u32 = 10;
    pub const NFPROTO: u32 = 15;
    pub const L4PROTO: u32 = 16;
}

pub mod ct {
    pub const STATE: u32 = 0;
    pub const DIRECTION: u32 = 1;
    pub const STATUS: u32 = 2;
    pub const MARK: u32 = 3;
    /// `ct state` bits.
    pub const NEW: u32 = 8;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    Link = 0,
    Network = 1,
    Transport = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmp {
    Eq = 0,
    Neq = 1,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
    Return,
    Goto(String),
}

/// One expression of a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    Meta {
        key: u32,
        dreg: u32,
    },
    MetaSet {
        key: u32,
        sreg: u32,
    },
    Ct {
        key: u32,
        dreg: u32,
    },
    CtSet {
        key: u32,
        sreg: u32,
    },
    Payload {
        base: Base,
        offset: u32,
        len: u32,
        dreg: u32,
    },
    Cmp {
        sreg: u32,
        op: Cmp,
        data: Vec<u8>,
    },
    /// `dreg = (sreg & mask) ^ xor`.
    Bitwise {
        sreg: u32,
        dreg: u32,
        mask: Vec<u8>,
        xor: Vec<u8>,
    },
    /// A named set, or with `id` an anonymous one of the same batch.
    Lookup {
        set: String,
        id: Option<u32>,
        sreg: u32,
        invert: bool,
    },
    Immediate {
        dreg: u32,
        data: Vec<u8>,
    },
    Verdict(Verdict),
    /// `fib daddr type`, into `dreg`.
    FibDaddrType {
        dreg: u32,
    },
    /// Redirects to the local socket on the port in `port`, of any family.
    Tproxy {
        port: u32,
    },
    /// NAT to the port in `port` on the address the packet came to.
    Redirect {
        port: u32,
    },
    /// Destination NAT to the address in `address`, of `family`.
    Dnat {
        family: u8,
        address: u32,
    },
    /// `reject`: with `tcp` a TCP reset, otherwise the family's unreachable with `code`.
    Reject {
        tcp: bool,
        code: u8,
    },
    /// Whether TCP option `kind` is present, into `dreg` as one byte.
    TcpOptionPresent {
        kind: u8,
        dreg: u32,
    },
    /// `dreg = htonl(sreg)` over `len` bytes of `size`-byte words.
    HostToNetwork {
        sreg: u32,
        dreg: u32,
        len: u32,
        size: u32,
    },
    Counter,
}

/// The type of a concatenation: its members' numbers shifted together, as `nft` builds it.
pub fn concat_type(types: &[u32]) -> u32 {
    types
        .iter()
        .fold(0, |concat, kind| (concat << TYPE_BITS) | kind)
}

/// A set as it is created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Set {
    pub name: String,
    /// `nft`'s type number, or a [`concat_type`].
    pub key_type: u32,
    /// Each member's length in bytes: one for a plain set, several for a concatenation.
    pub fields: Vec<u32>,
    pub interval: bool,
}

impl Set {
    /// The key's length: each member padded to four bytes when there are several.
    pub fn key_len(&self) -> u32 {
        match self.fields.as_slice() {
            [single] => *single,
            fields => fields.iter().map(|len| len.next_multiple_of(4)).sum(),
        }
    }
}

/// One element: a key, or with `end` the range from it to `end` inclusive (concatenations), or
/// with `interval_end` the end of an interval (plain interval sets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Element {
    pub key: Vec<u8>,
    pub end: Option<Vec<u8>>,
    pub interval_end: bool,
}

impl Element {
    pub fn key(key: Vec<u8>) -> Element {
        Element {
            key,
            end: None,
            interval_end: false,
        }
    }
}

/// The elements of a plain interval set of addresses or of 4-byte big-endian numbers: each
/// range's start, and the value after its end flagged as an end unless it runs to the last.
pub fn intervals(mut ranges: Vec<(u128, u128)>, width: usize) -> Vec<Element> {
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

/// Messages to send as one batch.
#[derive(Clone, Debug, Default)]
pub struct Batch {
    messages: Vec<Message>,
    next_set_id: u32,
}

fn header(family: u8) -> Attributes {
    Attributes::after(&[family, 0, 0, 0])
}

fn kind(message: u16) -> u16 {
    (NFNL_SUBSYS_NFTABLES << 8) | message
}

fn data(attributes: &mut Attributes, kind: u16, value: &[u8]) {
    attributes.nest(kind, |inner| {
        inner.bytes(NFTA_DATA_VALUE, value);
    });
}

/// What writes an expression's attributes.
type Writer<'a> = Box<dyn Fn(&mut Attributes) + 'a>;

impl Expr {
    fn write(&self, attributes: &mut Attributes) {
        let (name, write): (&str, Writer<'_>) = match self {
            Expr::Meta { key, dreg } => (
                "meta",
                Box::new(move |a: &mut Attributes| {
                    a.be32(1, *dreg).be32(2, *key);
                }),
            ),
            Expr::MetaSet { key, sreg } => (
                "meta",
                Box::new(move |a: &mut Attributes| {
                    a.be32(2, *key).be32(3, *sreg);
                }),
            ),
            Expr::Ct { key, dreg } => (
                "ct",
                Box::new(move |a: &mut Attributes| {
                    a.be32(1, *dreg).be32(2, *key);
                }),
            ),
            Expr::CtSet { key, sreg } => (
                "ct",
                Box::new(move |a: &mut Attributes| {
                    a.be32(2, *key).be32(4, *sreg);
                }),
            ),
            Expr::Payload {
                base,
                offset,
                len,
                dreg,
            } => (
                "payload",
                Box::new(move |a: &mut Attributes| {
                    a.be32(1, *dreg)
                        .be32(2, *base as u32)
                        .be32(3, *offset)
                        .be32(4, *len);
                }),
            ),
            Expr::Cmp {
                sreg,
                op,
                data: value,
            } => (
                "cmp",
                Box::new(move |a: &mut Attributes| {
                    a.be32(1, *sreg).be32(2, *op as u32);
                    data(a, 3, value);
                }),
            ),
            Expr::Bitwise {
                sreg,
                dreg,
                mask,
                xor,
            } => (
                "bitwise",
                Box::new(move |a: &mut Attributes| {
                    a.be32(1, *sreg)
                        .be32(2, *dreg)
                        .be32(3, u32::try_from(mask.len()).unwrap_or(0));
                    data(a, 4, mask);
                    data(a, 5, xor);
                }),
            ),
            Expr::Lookup {
                set,
                id,
                sreg,
                invert,
            } => (
                "lookup",
                Box::new(move |a: &mut Attributes| {
                    a.string(1, set).be32(2, *sreg);
                    if let Some(id) = id {
                        a.be32(4, *id);
                    }
                    if *invert {
                        a.be32(5, 1);
                    }
                }),
            ),
            Expr::Immediate { dreg, data: value } => (
                "immediate",
                Box::new(move |a: &mut Attributes| {
                    a.be32(1, *dreg);
                    data(a, 2, value);
                }),
            ),
            Expr::Verdict(verdict) => (
                "immediate",
                Box::new(move |a: &mut Attributes| {
                    a.be32(1, 0).nest(2, |data| {
                        data.nest(NFTA_DATA_VERDICT, |inner| {
                            let code: i32 = match verdict {
                                Verdict::Accept => 1,
                                Verdict::Drop => 0,
                                Verdict::Return => -5,
                                Verdict::Goto(_) => -4,
                            };
                            inner.bytes(NFTA_VERDICT_CODE, &code.to_be_bytes());
                            if let Verdict::Goto(chain) = verdict {
                                inner.string(NFTA_VERDICT_CHAIN, chain);
                            }
                        });
                    });
                }),
            ),
            Expr::FibDaddrType { dreg } => (
                "fib",
                Box::new(move |a: &mut Attributes| {
                    // NFT_FIB_RESULT_ADDRTYPE, NFTA_FIB_F_DADDR.
                    a.be32(1, *dreg).be32(2, 3).be32(3, 2);
                }),
            ),
            Expr::Tproxy { port } => (
                "tproxy",
                Box::new(move |a: &mut Attributes| {
                    a.be32(1, u32::from(NFPROTO_UNSPEC)).be32(3, *port);
                }),
            ),
            Expr::Redirect { port } => (
                "redir",
                Box::new(move |a: &mut Attributes| {
                    a.be32(1, *port);
                }),
            ),
            Expr::Dnat { family, address } => (
                "nat",
                Box::new(move |a: &mut Attributes| {
                    // NFT_NAT_DNAT.
                    a.be32(1, 1).be32(2, u32::from(*family)).be32(3, *address);
                }),
            ),
            Expr::Reject { tcp, code } => (
                "reject",
                Box::new(move |a: &mut Attributes| {
                    // NFT_REJECT_TCP_RST or NFT_REJECT_ICMP_UNREACH.
                    a.be32(1, u32::from(*tcp));
                    if !tcp {
                        a.bytes(2, &[*code]);
                    }
                }),
            ),
            Expr::TcpOptionPresent { kind, dreg } => (
                "exthdr",
                Box::new(move |a: &mut Attributes| {
                    // NFT_EXTHDR_F_PRESENT, NFT_EXTHDR_OP_TCPOPT.
                    a.be32(1, *dreg)
                        .bytes(2, &[*kind])
                        .be32(3, 0)
                        .be32(4, 1)
                        .be32(5, 1)
                        .be32(6, 1);
                }),
            ),
            Expr::HostToNetwork {
                sreg,
                dreg,
                len,
                size,
            } => (
                "byteorder",
                Box::new(move |a: &mut Attributes| {
                    // NFT_BYTEORDER_HTON.
                    a.be32(1, *sreg)
                        .be32(2, *dreg)
                        .be32(3, 1)
                        .be32(4, *len)
                        .be32(5, *size);
                }),
            ),
            Expr::Counter => (
                "counter",
                Box::new(move |a: &mut Attributes| {
                    a.be64(1, 0).be64(2, 0);
                }),
            ),
        };
        attributes.nest(NFTA_LIST_ELEM, |element| {
            element
                .string(NFTA_EXPR_NAME, name)
                .nest(NFTA_EXPR_DATA, |inner| write(inner));
        });
    }
}

/// A chain hooked into the stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hook {
    pub kind: &'static str,
    pub hook: u32,
    pub priority: i32,
}

impl Batch {
    pub fn new() -> Batch {
        Batch::default()
    }

    fn push(&mut self, message: u16, flags: u16, attributes: Attributes) {
        self.messages.push(Message {
            kind: kind(message),
            flags: flags | NLM_F_ACK,
            payload: attributes.into_bytes(),
        });
    }

    pub fn add_table(&mut self, family: u8, name: &str) {
        let mut attributes = header(family);
        attributes.string(NFTA_TABLE_NAME, name);
        self.push(NFT_MSG_NEWTABLE, NLM_F_CREATE, attributes);
    }

    /// Deletes a table, which must exist: add it first to delete one that may not.
    pub fn delete_table(&mut self, family: u8, name: &str) {
        let mut attributes = header(family);
        attributes.string(NFTA_TABLE_NAME, name);
        self.push(NFT_MSG_DELTABLE, 0, attributes);
    }

    pub fn add_chain(&mut self, family: u8, table: &str, name: &str, hook: Option<&Hook>) {
        let mut attributes = header(family);
        attributes
            .string(NFTA_CHAIN_TABLE, table)
            .string(NFTA_CHAIN_NAME, name);
        if let Some(hook) = hook {
            attributes.nest(NFTA_CHAIN_HOOK, |inner| {
                inner
                    .be32(NFTA_HOOK_HOOKNUM, hook.hook)
                    .bytes(NFTA_HOOK_PRIORITY, &hook.priority.to_be_bytes());
            });
            attributes
                .be32(NFTA_CHAIN_POLICY, NF_ACCEPT)
                .string(NFTA_CHAIN_TYPE, hook.kind);
        }
        self.push(NFT_MSG_NEWCHAIN, NLM_F_CREATE, attributes);
    }

    fn set_message(&mut self, family: u8, table: &str, set: &Set, flags: u32, id: u32) {
        let (key_type, fields) = (set.key_type, &set.fields);
        let mut attributes = header(family);
        attributes
            .string(NFTA_SET_TABLE, table)
            .string(NFTA_SET_NAME, &set.name)
            .be32(NFTA_SET_FLAGS, flags)
            .be32(NFTA_SET_KEY_TYPE, key_type)
            .be32(NFTA_SET_KEY_LEN, set.key_len())
            .be32(NFTA_SET_ID, id);
        if let [_] = fields.as_slice() {
            let order = if key_type == TYPE_IFNAME {
                BYTEORDER_HOST_ENDIAN
            } else {
                BYTEORDER_BIG_ENDIAN
            };
            let mut note = vec![NFTNL_UDATA_SET_KEYBYTEORDER, 4];
            note.extend_from_slice(&order.to_ne_bytes());
            attributes.bytes(NFTA_SET_USERDATA, &note);
        }
        if fields.len() > 1 {
            attributes.nest(NFTA_SET_DESC, |desc| {
                desc.nest(NFTA_SET_DESC_CONCAT, |concat| {
                    for field in fields {
                        concat.nest(NFTA_LIST_ELEM, |element| {
                            element.be32(NFTA_SET_FIELD_LEN, *field);
                        });
                    }
                });
            });
        }
        self.push(NFT_MSG_NEWSET, NLM_F_CREATE, attributes);
    }

    pub fn add_set(&mut self, family: u8, table: &str, set: &Set) {
        self.next_set_id += 1;
        let mut flags = if set.interval { NFT_SET_INTERVAL } else { 0 };
        if set.fields.len() > 1 && set.interval {
            flags |= NFT_SET_CONCAT;
        }
        let id = self.next_set_id;
        self.set_message(family, table, set, flags, id);
    }

    /// An anonymous constant set of single-field keys, for one rule of this batch: what that
    /// rule's lookup names.
    pub fn anonymous_set(
        &mut self,
        family: u8,
        table: &str,
        key_type: u32,
        key_len: u32,
        keys: &[Vec<u8>],
    ) -> Expr {
        self.next_set_id += 1;
        let id = self.next_set_id;
        let name = "__set%d";
        let set = Set {
            name: name.to_string(),
            key_type,
            fields: vec![key_len],
            interval: false,
        };
        self.set_message(
            family,
            table,
            &set,
            NFT_SET_ANONYMOUS | NFT_SET_CONSTANT,
            id,
        );
        let elements: Vec<Element> = keys.iter().cloned().map(Element::key).collect();
        self.elements(family, table, name, Some(id), &elements);
        Expr::Lookup {
            set: name.to_string(),
            id: Some(id),
            sreg: REG_1,
            invert: false,
        }
    }

    /// An anonymous constant interval set, as [`Batch::anonymous_set`] for ranges: `elements`
    /// are interval starts and ends as a plain interval set takes them.
    pub fn anonymous_interval_set(
        &mut self,
        family: u8,
        table: &str,
        key_type: u32,
        key_len: u32,
        elements: &[Element],
    ) -> Expr {
        self.next_set_id += 1;
        let id = self.next_set_id;
        let name = "__set%d";
        let set = Set {
            name: name.to_string(),
            key_type,
            fields: vec![key_len],
            interval: true,
        };
        self.set_message(
            family,
            table,
            &set,
            NFT_SET_ANONYMOUS | NFT_SET_CONSTANT | NFT_SET_INTERVAL,
            id,
        );
        self.elements(family, table, name, Some(id), elements);
        Expr::Lookup {
            set: name.to_string(),
            id: Some(id),
            sreg: REG_1,
            invert: false,
        }
    }

    /// Adds elements, in as many messages as they take.
    pub fn add_elements(&mut self, family: u8, table: &str, set: &str, elements: &[Element]) {
        self.elements(family, table, set, None, elements);
    }

    fn elements(
        &mut self,
        family: u8,
        table: &str,
        set: &str,
        id: Option<u32>,
        elements: &[Element],
    ) {
        let mut rest = elements;
        while !rest.is_empty() {
            let mut list = Attributes::new();
            let mut taken = 0;
            for element in rest {
                if taken > 0 && list.len() > ELEMENTS_PER_MESSAGE {
                    break;
                }
                list.nest(NFTA_LIST_ELEM, |inner| {
                    data(inner, NFTA_SET_ELEM_KEY, &element.key);
                    if let Some(end) = &element.end {
                        data(inner, NFTA_SET_ELEM_KEY_END, end);
                    }
                    if element.interval_end {
                        inner.be32(NFTA_SET_ELEM_FLAGS, NFT_SET_ELEM_INTERVAL_END);
                    }
                });
                taken += 1;
            }
            rest = &rest[taken..];
            let mut attributes = header(family);
            attributes
                .string(NFTA_SET_ELEM_LIST_TABLE, table)
                .string(NFTA_SET_ELEM_LIST_SET, set);
            if let Some(id) = id {
                attributes.be32(NFTA_SET_ELEM_LIST_SET_ID, id);
            }
            attributes.bytes(
                NFTA_SET_ELEM_LIST_ELEMENTS | crate::request::NLA_F_NESTED,
                &list.into_bytes(),
            );
            self.push(NFT_MSG_NEWSETELEM, NLM_F_CREATE, attributes);
        }
    }

    /// Removes every element of a set.
    pub fn flush_set(&mut self, family: u8, table: &str, set: &str) {
        let mut attributes = header(family);
        attributes
            .string(NFTA_SET_ELEM_LIST_TABLE, table)
            .string(NFTA_SET_ELEM_LIST_SET, set);
        self.push(NFT_MSG_DELSETELEM, 0, attributes);
    }

    pub fn add_rule(&mut self, family: u8, table: &str, chain: &str, expressions: &[Expr]) {
        let mut attributes = header(family);
        attributes
            .string(NFTA_RULE_TABLE, table)
            .string(NFTA_RULE_CHAIN, chain)
            .nest(NFTA_RULE_EXPRESSIONS, |list| {
                for expression in expressions {
                    expression.write(list);
                }
            });
        self.push(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, attributes);
    }

    pub fn len(&self) -> usize {
        self.messages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// The batch as it goes to the kernel, framed by its begin and end.
    pub fn messages(&self) -> Vec<Message> {
        let frame = |kind| {
            let [high, low] = NFNL_SUBSYS_NFTABLES.to_be_bytes();
            Message {
                kind,
                flags: 0,
                payload: vec![NFPROTO_UNSPEC, 0, high, low],
            }
        };
        let mut messages = vec![frame(NFNL_MSG_BATCH_BEGIN)];
        messages.extend(self.messages.iter().cloned());
        messages.push(frame(NFNL_MSG_BATCH_END));
        messages
    }

    /// Applies the batch: all of it, or on an error nothing.
    pub fn send(&self) -> io::Result<()> {
        if self.messages.is_empty() {
            return Ok(());
        }
        Socket::open(crate::request::NETFILTER)?.transact(&self.messages())
    }
}

/// Deletes the table if it is there; whether it was.
pub fn delete_table_if_present(family: u8, name: &str) -> io::Result<bool> {
    const ENOENT: i32 = 2;
    let mut batch = Batch::new();
    batch.delete_table(family, name);
    match batch.send() {
        Ok(()) => Ok(true),
        Err(error) => {
            if crate::request::errno(&error) == Some(ENOENT) {
                Ok(false)
            } else {
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_concatenation_has_the_type_nft_prints() {
        let v4 = concat_type(&[
            TYPE_IPADDR,
            TYPE_IPADDR,
            TYPE_INET_PROTOCOL,
            TYPE_INET_SERVICE,
        ]);
        assert_eq!(v4, (((((7 << 6) | 7) << 6) | 12) << 6) | 13);
        let set = Set {
            name: "capture4".into(),
            key_type: v4,
            fields: vec![4, 4, 1, 2],
            interval: true,
        };
        assert_eq!(set.key_len(), 16);
        let set = Set {
            name: "capture6".into(),
            key_type: 0,
            fields: vec![16, 16, 1, 2],
            interval: true,
        };
        assert_eq!(set.key_len(), 40);
    }

    #[test]
    fn a_batch_is_framed() {
        let mut batch = Batch::new();
        batch.add_table(NFPROTO_INET, "t");
        let messages = batch.messages();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].kind, NFNL_MSG_BATCH_BEGIN);
        assert_eq!(messages[0].payload, [0, 0, 0, 10]);
        assert_eq!(messages[1].kind, 10 << 8);
        assert_eq!(messages[1].flags, NLM_F_CREATE | NLM_F_ACK);
        assert_eq!(
            messages[1].payload,
            [
                &[NFPROTO_INET, 0, 0, 0][..],
                &6u16.to_ne_bytes(),
                &1u16.to_ne_bytes(),
                b"t\0\0\0"
            ]
            .concat()
        );
        assert_eq!(messages[2].kind, NFNL_MSG_BATCH_END);
    }

    #[test]
    fn many_elements_take_several_messages() {
        let mut batch = Batch::new();
        let elements: Vec<Element> = (0..4000u32)
            .map(|n| Element {
                key: n.to_be_bytes().repeat(10),
                end: Some(n.to_be_bytes().repeat(10)),
                interval_end: false,
            })
            .collect();
        batch.add_elements(NFPROTO_INET, "t", "s", &elements);
        assert!(batch.len() > 1);
        assert!(
            batch
                .messages()
                .iter()
                .all(|message| message.payload.len() < 65535)
        );
        let sent: usize = batch
            .messages()
            .iter()
            .flat_map(|message| crate::netlink::attributes(&message.payload[4..]))
            .filter(|(kind, _)| *kind == NFTA_SET_ELEM_LIST_ELEMENTS | crate::request::NLA_F_NESTED)
            .map(|(_, list)| crate::netlink::attributes(list).len())
            .sum();
        assert_eq!(sent, elements.len());
    }
}
