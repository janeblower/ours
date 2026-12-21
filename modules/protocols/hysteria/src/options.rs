use ours_codec::types::{ByteSlice, Duration, Listable, NetworkBytesCompat};
use ours_codec::{Cx, Decode, Encode, Options, Result};
use ours_config::options::{DialerOptions, ListenOptions, NetworkList, QUICOptions, ServerOptions};
use ours_json::{Member, Node, Value};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct HysteriaInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub up: Option<NetworkBytesCompat>,
    pub up_mbps: i64,
    pub down: Option<NetworkBytesCompat>,
    pub down_mbps: i64,
    pub obfs: Obfs,
    pub users: Vec<HysteriaUser>,
    /// Deprecated: use QUIC fields instead.
    #[config(rename = "recv_window_conn")]
    pub receive_window_conn: u64,
    /// Deprecated: use QUIC fields instead.
    #[config(rename = "recv_window_client")]
    pub receive_window_client: u64,
    /// Deprecated: use QUIC fields instead.
    pub max_conn_client: i64,
    /// Deprecated: use QUIC fields instead.
    pub disable_mtu_discovery: bool,
    pub quic: QUICOptions,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct HysteriaUser {
    pub name: String,
    pub auth: ByteSlice,
    #[config(rename = "auth_str")]
    pub auth_string: String,
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct HysteriaOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    pub hop: Hop,
    pub up: Option<NetworkBytesCompat>,
    pub up_mbps: i64,
    pub down: Option<NetworkBytesCompat>,
    pub down_mbps: i64,
    pub obfs: Obfs,
    pub auth: ByteSlice,
    #[config(rename = "auth_str")]
    pub auth_string: String,
    /// Deprecated: use QUIC fields instead.
    #[config(rename = "recv_window_conn")]
    pub receive_window_conn: u64,
    /// Deprecated: use QUIC fields instead.
    #[config(rename = "recv_window")]
    pub receive_window: u64,
    /// Deprecated: use QUIC fields instead.
    pub disable_mtu_discovery: bool,
    pub network: NetworkList,
    pub quic: QUICOptions,
}

/// Port hopping: the ports to hop over and how often.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Hop {
    pub ports: Listable<String>,
    pub interval: Duration,
}

/// `obfs: {xplus: {password}}`: the kind is the key, as hysteria2 writes its own.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(no_decode, no_encode)]
pub struct Obfs {
    pub password: String,
}

impl Decode for Obfs {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        use ours_config::error;
        let [kind]: [Member; 1] = ours_config::members(node, "obfs")?
            .try_into()
            .map_err(|_| {
                error(
                    node.span,
                    "obfs: one kind expected, as `obfs: {xplus: {password}}`",
                )
            })?;
        if kind.key != "xplus" {
            return Err(error(
                kind.key_span,
                format!("obfs: unknown kind `{}`, expected xplus", kind.key),
            ));
        }
        let mut fields = ours_config::members(&kind.value, "xplus")?;
        let password = ours_config::take(&mut fields, "password")
            .ok_or_else(|| error(kind.key_span, "obfs.xplus: expected `password`"))?;
        ours_config::finish(&fields, "obfs.xplus", &["password"])?;
        self.password.decode(&password.value, cx)
    }
}

impl Encode for Obfs {
    fn encode(&self) -> Value {
        let xplus = Value::Object(vec![Member::new("password", self.password.encode())]);
        Value::Object(vec![Member::new("xplus", xplus)])
    }

    fn is_empty_value(&self) -> bool {
        self.password.is_empty()
    }
}
