use ours_api::options::UDPNATBehavior;
use ours_codec::types::{ByteSlice, Duration, IpAddr, Listable, Prefix, Prefixable};
use ours_codec::{Cx, Decode, Encode, Options};
use ours_json::{Node, Value};

/// sing-box's `WireGuardEndpointOptions`, with `mode` of this implementation.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct WireGuardEndpointOptions {
    pub system: bool,
    pub name: String,
    pub mtu: u32,
    pub address: Listable<Prefix>,
    pub private_key: String,
    pub listen_port: u16,
    pub peers: Vec<WireGuardPeer>,
    pub udp_timeout: Duration,
    pub udp_mapping: UDPNATBehavior,
    pub udp_filtering: UDPNATBehavior,
    pub udp_nat_max: u32,
    pub workers: i64,
    pub on_demand: bool,
    /// `kernel`, `userspace` or `auto`: who runs the interface.
    pub mode: String,
    /// The transport ciphers offered, by priority: `chacha20-poly1305`, `aes-gcm-128`,
    /// `aes-gcm-256`.
    pub ciphers: Listable<String>,
    /// AmneziaWG obfuscation; absent or all zero is plain WireGuard.
    pub awg: Option<AwgOptions>,
    /// A `wg`/`awg` configuration file, the source of every field it can express.
    pub config_file: String,
    /// `auto` (the WAN's addresses, the default), `all`, an interface name or an address: where
    /// the peers' datagrams are taken.
    pub listen: String,
    /// `auto` or `host:port`: what clients are given to reach the endpoint at.
    pub public_endpoint: String,
    /// The resolvers clients are told to use; the endpoint itself resolves nothing for them.
    pub dns: Listable<IpAddr>,
    /// What a warning should say about the configuration as it was read.
    #[config(skip)]
    pub warnings: Vec<String>,
}

/// AmneziaWG's interface parameters, named as its configuration files and its UAPI name them.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct AwgOptions {
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    pub s1: u16,
    pub s2: u16,
    pub s3: u16,
    pub s4: u16,
    pub h1: Range,
    pub h2: Range,
    pub h3: Range,
    pub h4: Range,
    pub i1: String,
    pub i2: String,
    pub i3: String,
    pub i4: String,
    pub i5: String,
    /// 32 bytes, base64 as `awg genkey` writes them or 64 hex digits.
    pub header_protection_key: String,
    pub content_padding_addition: Range,
    /// Seconds.
    pub rekey_after_time: Range,
    pub rekey_timeout: Range,
    pub reject_after_time: Range,
    pub keepalive_timeout: Range,
    pub max_handshake_attempts: Range,
    pub random_trailers: bool,
    pub disable_cookies: bool,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct WireGuardPeer {
    /// Who the peer is, for people; `# Name = ` in a configuration file.
    pub name: String,
    pub address: String,
    pub port: u16,
    pub public_key: String,
    pub pre_shared_key: String,
    pub allowed_ips: Listable<Prefixable>,
    /// Seconds; AmneziaWG takes a range `N-M` too.
    pub persistent_keepalive_interval: Range,
    pub reserved: ByteSlice,
    /// `false` keeps the peer and its addresses and refuses its handshakes; `# Enabled = false`
    /// in a configuration file.
    pub enabled: Option<bool>,
}

impl WireGuardPeer {
    pub fn enabled(&self) -> bool {
        self.enabled != Some(false)
    }
}

/// A number, as a number or a string `N`, or a range of them, `N-M`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Range(pub String);

impl Decode for Range {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> ours_codec::Result<()> {
        if let Value::String(_) | Value::Null = node.value {
            return self.0.decode(node, cx);
        }
        let mut number: u32 = 0;
        number.decode(node, cx).map_err(|_| {
            cx.error(
                node,
                format_args!("a number or a range `N-M`, not {}", node.value.kind()),
            )
        })?;
        self.0 = number.to_string();
        Ok(())
    }
}

impl Encode for Range {
    fn encode(&self) -> Value {
        match self.0.parse::<u32>() {
            Ok(number) => number.encode(),
            Err(_) => self.0.encode(),
        }
    }

    fn is_empty_value(&self) -> bool {
        self.0.is_empty()
    }
}

impl ours_codec::References for Range {}
