//! What an inbound listens with and an outbound names its server by, shared by the protocols.

use ours_api::Destination;
use ours_codec::types::{Addr, Duration};
use ours_codec::{Cx, Decode, Encode, Options, Result};
use ours_json::{Node, Value};

use crate::options::FwMark;

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct ServerOptions {
    #[config(always)]
    pub server: String,
    pub server_port: u16,
}

impl ServerOptions {
    /// Where the server is: an address spelled in `server` is that address, anything else a
    /// domain.
    pub fn destination(&self) -> Destination {
        self.destination_at(self.server_port)
    }

    /// As [`ServerOptions::destination`], at `port` instead of `server_port`.
    pub fn destination_at(&self, port: u16) -> Destination {
        Destination::from_host(&self.server, port)
    }
}

/// The options of a type that has none.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct StubOptions {}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct ListenOptions {
    pub listen: Option<Addr>,
    pub listen_port: u16,
    pub bind_interface: String,
    pub routing_mark: FwMark,
    pub reuse_addr: bool,
    #[config(reference = "network_namespace")]
    pub netns: String,
    pub disable_tcp_keep_alive: bool,
    pub tcp_keep_alive: Duration,
    pub tcp_keep_alive_interval: Duration,
    pub tcp_fast_open: bool,
    pub tcp_multi_path: bool,
    /// Ours: `TCP_CONGESTION` of the accepted connections.
    pub tcp_congestion: String,
    pub udp_fragment: Option<bool>,
    pub udp_timeout: UDPTimeoutCompat,
    /// Ours: how long an accepted connection has to send its first request.
    pub handshake_timeout: Duration,
    /// Ours: how many accepted connections may be short of their first request at once.
    pub max_handshakes: u32,
    #[config(reference = "inbound")]
    pub detour: String,
}

/// A `tcp_congestion` member: none when empty, refused when the kernel lacks the algorithm.
pub fn tcp_congestion(name: &str) -> Result<Option<String>, String> {
    if name.is_empty() {
        return Ok(None);
    }
    ours_net_sys::check_tcp_congestion(name)?;
    Ok(Some(name.to_string()))
}

impl ListenOptions {
    /// What the listening socket is bound with; `None` without an address.
    pub fn socket_identity(&self) -> Option<ours_api::SocketIdentity> {
        if self.listen.is_none() && self.listen_port == 0 {
            return None;
        }
        Some(ours_api::SocketIdentity {
            address: self
                .listen
                .as_ref()
                .map(|addr| addr.0.to_string())
                .unwrap_or_default(),
            port: self.listen_port,
            bind_interface: self.bind_interface.clone(),
            routing_mark: self.routing_mark.0,
            reuse_addr: self.reuse_addr,
            netns: self.netns.clone(),
        })
    }

    /// The options a listening socket and the connections it accepts are opened with, in the
    /// instance `services` belong to.
    pub fn socket_options(
        &self,
        services: &ours_api::Services,
    ) -> Result<ours_net_sys::SocketOptions, String> {
        let duration = |value: &Duration| {
            u64::try_from(value.as_nanos())
                .ok()
                .filter(|&nanos| nanos > 0)
                .map(std::time::Duration::from_nanos)
        };
        Ok(ours_net_sys::SocketOptions {
            bind_interface: Some(self.bind_interface.clone()).filter(|name| !name.is_empty()),
            routing_mark: self.routing_mark.0,
            own_mark: super::own_mark(services),
            reuse_addr: self.reuse_addr,
            tcp_keep_alive: duration(&self.tcp_keep_alive),
            tcp_keep_alive_interval: duration(&self.tcp_keep_alive_interval),
            disable_keep_alive: self.disable_tcp_keep_alive,
            tcp_fast_open: self.tcp_fast_open,
            tcp_multi_path: self.tcp_multi_path,
            tcp_congestion: tcp_congestion(&self.tcp_congestion)?,
            udp_fragment: self.udp_fragment.unwrap_or(false),
            netns: ours_net_sys::netns::listen_path(&self.netns)?,
            handshake_timeout: duration(&self.handshake_timeout),
            max_handshakes: (self.max_handshakes > 0).then_some(self.max_handshakes as usize),
            ..ours_net_sys::SocketOptions::default()
        })
    }
}

/// A UDP timeout: a duration, or a number of seconds as older configurations wrote it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UDPTimeoutCompat(pub Duration);

impl Decode for UDPTimeoutCompat {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        // A plain `json.Unmarshal` into int64 first; `null` is zero there.
        let mut seconds: i64 = 0;
        if seconds.decode(node, cx).is_ok() {
            self.0 = Duration(seconds.wrapping_mul(1_000_000_000));
            return Ok(());
        }
        self.0.decode(node, cx)
    }
}

impl Encode for UDPTimeoutCompat {
    fn encode(&self) -> Value {
        self.0.encode()
    }

    fn is_empty_value(&self) -> bool {
        self.0.is_empty_value()
    }
}

impl ours_codec::References for UDPTimeoutCompat {}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(host: &str, port: u16) -> ServerOptions {
        ServerOptions {
            server: host.to_string(),
            server_port: port,
        }
    }

    #[test]
    fn server_destination_is_an_address_or_a_domain() {
        assert_eq!(
            server("192.0.2.1", 443).destination(),
            Destination::Socket(([192, 0, 2, 1], 443).into())
        );
        assert_eq!(
            server("2001:db8::1", 443).destination(),
            Destination::Socket("[2001:db8::1]:443".parse().unwrap())
        );
        assert_eq!(
            server("proxy.example", 443).destination(),
            Destination::Domain("proxy.example".into(), 443)
        );
    }

    #[test]
    fn server_destination_at_replaces_the_port() {
        assert_eq!(
            server("proxy.example", 0).destination_at(8443),
            Destination::Domain("proxy.example".into(), 8443)
        );
    }
}
