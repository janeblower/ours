//! Which CPUs the shards run on, and what memory the process spends where. Not in sing-box: an
//! extension of this implementation.

use ours_json::{Node, Value};

use ours_codec::types::MemoryBytes;
use ours_codec::{Cx, Decode, Encode, Options, Result};

/// The top-level `runtime` section.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct RuntimeOptions {
    pub cpus: Cpus,
    pub cpu_affinity: CpuAffinity,
    /// How many shards to run; 0 for one per CPU of `cpus`.
    pub shards: u32,
    pub stream_placement: StreamPlacement,
    /// What the receive windows of all QUIC connections together may grow by beyond the
    /// windows they start with; unset or 0 for the default, which follows the machine's memory.
    pub quic_window_budget: Option<MemoryBytes>,
    pub zerocopy: Zerocopy,
}

impl RuntimeOptions {
    /// `quic_window_budget` in bytes, `None` for the default.
    pub fn quic_window_budget(&self) -> Option<u64> {
        self.quic_window_budget
            .as_ref()
            .map(MemoryBytes::value)
            .filter(|&bytes| bytes > 0)
    }
}

/// The CPUs the shards may use.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Cpus {
    /// Those the process may run on.
    #[default]
    Auto,
    List(Vec<usize>),
}

impl Decode for Cpus {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        *self = match &node.value {
            Value::Null => Cpus::Auto,
            Value::String(text) if text == "auto" => Cpus::Auto,
            Value::Array(_) => {
                let mut list: Vec<u32> = Vec::new();
                list.decode(node, cx)?;
                if list.is_empty() {
                    return Err(cx.error(node, "cpus: the list is empty; leave out the key or write `auto` for every CPU the process may use"));
                }
                let mut cpus: Vec<usize> = Vec::with_capacity(list.len());
                for cpu in list {
                    let cpu = cpu as usize;
                    if cpus.contains(&cpu) {
                        return Err(cx.error(node, format_args!("cpus: CPU {cpu} is listed twice")));
                    }
                    cpus.push(cpu);
                }
                Cpus::List(cpus)
            }
            _ => return Err(cx.error(node, "cpus: expected `auto` or a list of CPU numbers")),
        };
        Ok(())
    }
}

impl Encode for Cpus {
    fn encode(&self) -> Value {
        match self {
            Cpus::Auto => Value::String("auto".to_string()),
            Cpus::List(cpus) => cpus
                .iter()
                .map(|&cpu| cpu as u64)
                .collect::<Vec<u64>>()
                .encode(),
        }
    }

    fn is_empty_value(&self) -> bool {
        *self == Cpus::Auto
    }
}

impl ours_codec::References for Cpus {}

/// How a shard's thread is tied to the CPUs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CpuAffinity {
    /// Shard `i` runs on the `i`-th CPU of the list, wrapping around.
    Pin,
    /// Each shard runs on any CPU of the list, where the system scheduler puts it: off a CPU
    /// that the network card's interrupts keep busy, for one.
    #[default]
    None,
}

impl CpuAffinity {
    pub fn as_str(&self) -> &'static str {
        match self {
            CpuAffinity::Pin => "pin",
            CpuAffinity::None => "none",
        }
    }
}

impl Decode for CpuAffinity {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut text = String::new();
        text.decode(node, cx)?;
        *self = match text.as_str() {
            "pin" => CpuAffinity::Pin,
            "" | "none" => CpuAffinity::None,
            _ => {
                return Err(cx.error(
                    node,
                    format_args!("unknown cpu_affinity: {text} (expected `pin` or `none`)"),
                ));
            }
        };
        Ok(())
    }
}

impl Encode for CpuAffinity {
    fn encode(&self) -> Value {
        Value::String(self.as_str().to_string())
    }

    fn is_empty_value(&self) -> bool {
        *self == CpuAffinity::default()
    }
}

impl ours_codec::References for CpuAffinity {}

/// Where the streams of a multiplexed connection, an HTTP/2 session's, are served.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StreamPlacement {
    /// On the connection's shard, or on a clearly less loaded one: one heavy stream then takes
    /// two cores, the session on one and the stream's relay on the other.
    #[default]
    Spread,
    /// Always on the connection's shard.
    Local,
}

impl StreamPlacement {
    pub fn as_str(&self) -> &'static str {
        match self {
            StreamPlacement::Spread => "spread",
            StreamPlacement::Local => "local",
        }
    }
}

impl Decode for StreamPlacement {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut text = String::new();
        text.decode(node, cx)?;
        *self = match text.as_str() {
            "" | "spread" => StreamPlacement::Spread,
            "local" => StreamPlacement::Local,
            _ => {
                return Err(cx.error(
                    node,
                    format_args!("unknown stream_placement: {text} (expected `spread` or `local`)"),
                ));
            }
        };
        Ok(())
    }
}

impl Encode for StreamPlacement {
    fn encode(&self) -> Value {
        Value::String(self.as_str().to_string())
    }

    fn is_empty_value(&self) -> bool {
        *self == StreamPlacement::default()
    }
}

impl ours_codec::References for StreamPlacement {}

/// Which sends hand their data to the kernel by MSG_ZEROCOPY instead of copying it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Zerocopy {
    Off,
    /// A whole buffer a relay read itself into a plain TCP socket, and UDP batches.
    #[default]
    Basic,
    /// Also data read in pieces or records into a plain TCP socket and the records of TLS, with
    /// at most two sends in flight on a socket.
    All,
}

impl Zerocopy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Zerocopy::Off => "off",
            Zerocopy::Basic => "basic",
            Zerocopy::All => "all",
        }
    }
}

impl Decode for Zerocopy {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut text = String::new();
        text.decode(node, cx)?;
        *self = match text.as_str() {
            "off" => Zerocopy::Off,
            "" | "basic" => Zerocopy::Basic,
            "all" => Zerocopy::All,
            _ => {
                return Err(cx.error(
                    node,
                    format_args!("unknown zerocopy: {text} (expected `off`, `basic` or `all`)"),
                ));
            }
        };
        Ok(())
    }
}

impl Encode for Zerocopy {
    fn encode(&self) -> Value {
        Value::String(self.as_str().to_string())
    }

    fn is_empty_value(&self) -> bool {
        *self == Zerocopy::default()
    }
}

impl ours_codec::References for Zerocopy {}
