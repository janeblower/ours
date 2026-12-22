//! What an inbound listens with and an outbound names its server by, shared by the protocols.

use ours_api::Destination;
use ours_codec::types::{Addr, Duration};
use ours_codec::{Cx, Decode, Encode, Options, Result};
use ours_json::{Node, Value};

use crate::options::{FwMark, Tcp};

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct ServerOptions {
    #[config(always)]
    pub server: String,
    pub server_port: u16,
}

impl ServerOptions {
    /// [`ServerOptions::destination`] of a block that names both the server and its port.
    pub fn required(&self) -> Result<Destination, String> {
        if self.server.is_empty() {
            return Err("server is required".to_string());
        }
        if self.server_port == 0 {
            return Err("server_port is required".to_string());
        }
        Ok(self.destination())
    }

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
    /// The entity's `listener` block, which the loader puts here.
    pub listener: Listener,
    #[config(reference = "inbound")]
    pub detour: String,
}

/// The socket options of an inbound, the same for every protocol.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct Listener {
    #[config(rename = "interface")]
    pub bind_interface: String,
    #[config(rename = "fwmark")]
    pub routing_mark: FwMark,
    pub reuse_addr: bool,
    #[config(reference = "network_namespace")]
    pub netns: String,
    pub tcp: Tcp,
    pub udp: ListenUdp,
    pub first_request: FirstRequest,
}

/// The shared `udp` block of a listener.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct ListenUdp {
    pub timeout: UDPTimeout,
    pub fragment: Option<bool>,
}

/// What an accepted connection is allowed before its first request.
#[derive(Options, Clone, Debug, Default, PartialEq)]
#[config(omitempty)]
pub struct FirstRequest {
    /// Ours: how long an accepted connection has to send its first request.
    pub timeout: Duration,
    /// Ours: how many accepted connections may be short of their first request at once.
    pub limit: u32,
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
    /// The address to listen on: every address of both families when none is written.
    pub fn address(&self) -> std::result::Result<std::net::IpAddr, String> {
        match &self.listen {
            Some(addr) => addr
                .0
                .to_std()
                .ok_or_else(|| "listen: invalid address".into()),
            None => Ok(std::net::Ipv6Addr::UNSPECIFIED.into()),
        }
    }

    /// The `udp.timeout` in nanoseconds, when one is set.
    pub fn udp_timeout(&self) -> Option<u64> {
        self.listener
            .udp
            .timeout
            .0
            .positive()
            .map(|timeout| timeout.as_nanos() as u64)
    }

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
            bind_interface: self.listener.bind_interface.clone(),
            routing_mark: self.listener.routing_mark.0,
            reuse_addr: self.listener.reuse_addr,
            netns: self.listener.netns.clone(),
        })
    }

    /// The options a listening socket and the connections it accepts are opened with, in the
    /// instance `services` belong to.
    pub fn socket_options(
        &self,
        services: &ours_api::Services,
    ) -> Result<ours_net_sys::SocketOptions, String> {
        let duration = |value: &Duration| value.positive();
        let listener = &self.listener;
        Ok(ours_net_sys::SocketOptions {
            bind_interface: Some(listener.bind_interface.clone()).filter(|name| !name.is_empty()),
            routing_mark: listener.routing_mark.0,
            own_mark: super::own_mark(services),
            reuse_addr: listener.reuse_addr,
            tcp_keep_alive: duration(&listener.tcp.keep_alive.idle),
            tcp_keep_alive_interval: duration(&listener.tcp.keep_alive.interval),
            disable_keep_alive: listener.tcp.keep_alive.off,
            tcp_fast_open: listener.tcp.fast_open,
            tcp_multi_path: listener.tcp.multi_path,
            tcp_congestion: tcp_congestion(&listener.tcp.congestion)?,
            udp_fragment: listener.udp.fragment.unwrap_or(false),
            netns: crate::dial::namespaces(services).listen_path(&listener.netns)?,
            handshake_timeout: duration(&listener.first_request.timeout),
            max_handshakes: (listener.first_request.limit > 0)
                .then_some(listener.first_request.limit as usize),
            ..ours_net_sys::SocketOptions::default()
        })
    }
}

/// A UDP timeout. sing-box also takes a number of seconds; here a duration is written with its
/// unit, as every other one is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UDPTimeout(pub Duration);

impl Decode for UDPTimeout {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        if let Value::Number(number) = &node.value {
            return Err(cx.error(
                node,
                format_args!("a duration takes its unit: write `{}s`", number.as_str()),
            ));
        }
        self.0.decode(node, cx)
    }
}

impl Encode for UDPTimeout {
    fn encode(&self) -> Value {
        self.0.encode()
    }

    fn is_empty_value(&self) -> bool {
        self.0.is_empty_value()
    }
}

impl ours_codec::References for UDPTimeout {}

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
