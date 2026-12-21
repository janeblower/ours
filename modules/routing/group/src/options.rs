//! A group as its section writes it: the members and how one of them is chosen.

use ours_codec::types::Duration;
use ours_codec::{Cx, Decode, Encode, Options, Reference, References, Result};
use ours_json::{Member, Node, Value};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct GroupOptions {
    #[config(always)]
    #[config(reference = "outbound")]
    #[config(rename = "members")]
    pub outbounds: Vec<String>,
    pub interrupt_exist_connections: bool,
    pub rank: Rank,
    /// Members may be none: they come from subscriptions, which may have no server now. The
    /// loader sets it.
    #[config(skip)]
    pub allow_empty: bool,
}

/// Who chooses among the members, and by what.
#[derive(Clone, Debug, PartialEq)]
pub enum Rank {
    /// A person does, and the choice stays.
    Manual(Manual),
    /// The first member that answers, in the order written.
    Order(Automatic),
    /// The member that answered the last probe soonest.
    Delay(Automatic),
    /// The member that answered the last probes soonest and most evenly.
    Stable(Stable),
}

impl Default for Rank {
    fn default() -> Self {
        Rank::Manual(Manual::default())
    }
}

impl Rank {
    pub fn name(&self) -> &'static str {
        match self {
            Rank::Manual(_) => "manual",
            Rank::Order(_) => "order",
            Rank::Delay(_) => "delay",
            Rank::Stable(_) => "stable",
        }
    }
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Manual {
    /// The member chosen until a person chooses; the first one without it.
    #[config(reference = "outbound")]
    pub default: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Automatic {
    pub pick: Pick,
    pub spread: Spread,
    pub probe: Option<Probe>,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Stable {
    /// How many of the last probes count; zero is the default.
    pub samples: u16,
    /// The share of those probes, in percent, a member may fail and still be chosen.
    pub max_failures: Option<u8>,
    #[config(flatten)]
    pub automatic: Automatic,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct Probe {
    pub url: String,
    pub interval: Duration,
    pub idle_timeout: Duration,
    /// Milliseconds a member outside the choice must be sooner by to take a place in it.
    pub tolerance: u16,
    /// Probes in a row a member that failed must answer to be chosen again.
    pub recovery: u16,
}

/// How many of the best members connections go to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    Count(u16),
    All,
}

impl Default for Pick {
    fn default() -> Self {
        Pick::Count(1)
    }
}

/// How connections are shared among the members picked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Spread {
    /// One site, one member.
    #[default]
    Hash,
    RoundRobin,
    Random,
    /// One client at one site keeps its member for this long.
    Sticky(Duration),
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
struct Sticky {
    ttl: Duration,
}

/// `name` alone or `name: {members}`: the name and what is under it.
fn named<'a>(node: &'a Node, cx: &Cx, what: &str) -> Result<(&'a str, Option<&'a Node>)> {
    match &node.value {
        Value::String(name) => Ok((name, None)),
        Value::Object(members) => match members.as_slice() {
            [only] => Ok((
                &only.key,
                Some(&only.value).filter(|value| !matches!(value.value, Value::Null)),
            )),
            _ => Err(cx.error(
                node,
                format_args!("{what}: one name, alone or with its members"),
            )),
        },
        _ => Err(cx.type_error(node, "string or object")),
    }
}

fn under<T: Decode + Default>(body: Option<&Node>, cx: &mut Cx) -> Result<T> {
    match body {
        Some(body) => ours_codec::decode_new(body, cx),
        None => Ok(T::default()),
    }
}

fn keyed(name: &str, value: Value) -> Value {
    match value {
        Value::Object(members) if members.is_empty() => Value::String(name.to_string()),
        value => Value::Object(vec![Member::new(name, value)]),
    }
}

impl Decode for Rank {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        if matches!(node.value, Value::Null) {
            return Ok(());
        }
        let (name, body) = named(node, cx, "rank")?;
        *self = match name {
            "manual" => Rank::Manual(under(body, cx)?),
            "order" => Rank::Order(under(body, cx)?),
            "delay" => Rank::Delay(under(body, cx)?),
            "stable" => Rank::Stable(under(body, cx)?),
            _ => {
                return Err(cx.error(
                    node,
                    format_args!("unknown rank: {name}, expected manual, order, delay or stable"),
                ));
            }
        };
        Ok(())
    }
}

impl Encode for Rank {
    fn encode(&self) -> Value {
        let members = match self {
            Rank::Manual(manual) => manual.encode(),
            Rank::Order(automatic) | Rank::Delay(automatic) => automatic.encode(),
            Rank::Stable(stable) => stable.encode(),
        };
        keyed(self.name(), members)
    }

    fn is_empty_value(&self) -> bool {
        *self == Rank::default()
    }
}

impl References for Rank {
    fn references(&self, out: &mut Vec<Reference>) {
        if let Rank::Manual(manual) = self {
            manual.references(out);
        }
    }
}

impl Decode for Pick {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        *self = match &node.value {
            Value::Null => Pick::default(),
            Value::String(all) if all == "all" => Pick::All,
            _ => {
                let mut count: u16 = 0;
                count
                    .decode(node, cx)
                    .map_err(|_| cx.error(node, "pick: a number of members or `all`"))?;
                if count == 0 {
                    return Err(cx.error(node, "pick: at least one member"));
                }
                Pick::Count(count)
            }
        };
        Ok(())
    }
}

impl Encode for Pick {
    fn encode(&self) -> Value {
        match self {
            Pick::Count(count) => count.encode(),
            Pick::All => Value::String("all".to_string()),
        }
    }

    fn is_empty_value(&self) -> bool {
        *self == Pick::default()
    }
}

impl References for Pick {}

impl Decode for Spread {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        if matches!(node.value, Value::Null) {
            return Ok(());
        }
        let (name, body) = named(node, cx, "spread")?;
        *self = match name {
            "hash" => Spread::Hash,
            "round-robin" => Spread::RoundRobin,
            "random" => Spread::Random,
            "sticky" => Spread::Sticky(under::<Sticky>(body, cx)?.ttl),
            _ => {
                return Err(cx.error(
                    node,
                    format_args!(
                        "unknown spread: {name}, expected hash, round-robin, random or sticky"
                    ),
                ));
            }
        };
        if body.is_some() && !matches!(self, Spread::Sticky(_)) {
            return Err(cx.error(node, format_args!("spread: {name} has no members")));
        }
        Ok(())
    }
}

impl Encode for Spread {
    fn encode(&self) -> Value {
        match self {
            Spread::Hash => Value::String("hash".to_string()),
            Spread::RoundRobin => Value::String("round-robin".to_string()),
            Spread::Random => Value::String("random".to_string()),
            Spread::Sticky(ttl) => keyed("sticky", Sticky { ttl: *ttl }.encode()),
        }
    }

    fn is_empty_value(&self) -> bool {
        *self == Spread::default()
    }
}

impl References for Spread {}
