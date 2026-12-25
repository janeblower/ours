//! The `wireguard` endpoint: a WireGuard interface of its own that routes reach as an outbound
//! and whose peers' connections reach the routing as an inbound's.
//!
//! In userspace mode the interface is a TUN device and the kernel's TCP/IP stack: connections
//! through the tunnel are sockets bound to the device, and the packets the device hands over are
//! sealed for the peers here (see `io`). What peers open towards other addresses is rewritten to
//! the endpoint's own listener (see `nat`).
//!
//! In kernel mode the interface is a kernel module's (see `kernel`); `auto` takes it when the
//! module is there and the configuration needs nothing the module lacks.

#[cfg(feature = "awg")]
mod awg;
#[cfg(not(feature = "awg"))]
#[path = "plain.rs"]
mod awg;
pub mod conf;
mod detour;
mod io;
mod kernel;
pub mod listen;
pub mod nat;
pub mod options;
mod resolve;
mod tun;

use ours_api::lock;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use ours_api::dial::Dialer;
use ours_api::dispatch::UDP_TIMEOUT;
use ours_api::shard::Handover;
use ours_api::{
    BoxFuture, Destination, Dispatch, Inbound, Metadata, Network, Outbound, PacketConn, ShardInfo,
    SocketIdentity, Stream,
};
use ours_config::dial::DialOptions;
use ours_net_info::wireguard::Kind;
use ours_net_sys::SocketOptions;
use ours_relay::udpnat::{ReplySender, UdpNat, UdpNatConfig};
#[cfg(feature = "ciphers")]
use ours_wireguard::ciphers::{self, Cipher, Ciphers};
use ours_wireguard::device::{Device, PeerConfig};
use ours_wireguard::ext::{Negotiation, Plain, Wire};
use tokio::io::unix::AsyncFd;
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use options::WireGuardEndpointOptions;

const TYPE: &str = "wireguard";
/// sing-box's default MTU of a WireGuard endpoint.
const DEFAULT_MTU: u32 = 1408;

/// The device last started on each interface: a reload builds the endpoint anew, and the peers it
/// did not change must not notice.
static DEVICES: LazyLock<Mutex<HashMap<String, Weak<Device>>>> = LazyLock::new(Mutex::default);

pub struct WireGuard {
    tag: Arc<str>,
    name: String,
    mtu: u32,
    addresses: Vec<(IpAddr, u8)>,
    /// The peers' allowed IPs, masked.
    routes: Vec<(IpAddr, u8)>,
    listen_port: u16,
    identity: Option<SocketIdentity>,
    /// The socket to the peers: interface, mark.
    socket: SocketOptions,
    udp_timeout: Duration,
    shared: Arc<io::Shared>,
    udp_nat: Arc<UdpNat>,
    dialer: Arc<dyn Dialer>,
    /// Set in kernel mode: the interface the kernel module runs.
    kernel: Option<kernel::Plan>,
    listen: listen::Listen,
    /// `dial.detour`: the peers are reached through that outbound only.
    detour: Option<detour::Detour>,
    running: Mutex<Running>,
    /// The instance's time, which the handshakes of the status are told in.
    clock: ours_clock::Clock,
    /// By public key: the peer's name, and whether it comes to this endpoint rather than being
    /// dialed by it.
    people: HashMap<[u8; 32], (String, bool)>,
}

#[derive(Default)]
struct Running {
    device: Option<tun::Device>,
    /// The first queue, until the first shard takes it.
    first_queue: Option<OwnedFd>,
    port: u16,
    /// What the shards' sockets receive, opened on every shard.
    pipeline: Option<Arc<io::Pipeline>>,
    tasks: Vec<JoinHandle<()>>,
    /// Kernel mode: the hold on the interface, and the listeners' ports the shards share.
    link: Option<kernel::Handle>,
    ports: Option<kernel::Ports>,
    filter: Option<listen::Filter>,
}

fn decode(node: &ours_json::Node) -> ours_codec::Result<ours_api::config::Decoded> {
    let mut cx = ours_codec::Cx::new();
    cx.exact_names = true;
    let mut options: WireGuardEndpointOptions = ours_codec::decode_new(node, &mut cx)?;
    // Read here, not when built, so that a reload sees the file's changes as the endpoint's.
    if !options.config_file.is_empty() {
        conf::load(&mut options).map_err(|error| cx.error(node, error))?;
    }
    let mut decoded = ours_api::config::Decoded::new(options);
    // Only what clients are given: changing it must not cut their tunnels.
    if let ours_json::Value::Object(mut members) = decoded.canonical.clone() {
        members.retain(|member| member.key != "dns");
        decoded.cold = Some(ours_json::Value::Object(members));
    }
    Ok(decoded)
}

fn masked(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(v4) => IpAddr::V4(
            (u32::from(v4)
                & u32::MAX
                    .checked_shl(32 - u32::from(prefix.min(32)))
                    .unwrap_or(0))
            .into(),
        ),
        IpAddr::V6(v6) => IpAddr::V6(
            (u128::from(v6)
                & u128::MAX
                    .checked_shl(128 - u32::from(prefix.min(128)))
                    .unwrap_or(0))
            .into(),
        ),
    }
}

/// Whether the prefix of an address of the device (whose route the kernel adds) holds `route`.
fn covers(own: (IpAddr, u8), route: (IpAddr, u8)) -> bool {
    own.0.is_ipv4() == route.0.is_ipv4()
        && route.1 >= own.1
        && masked(route.0, own.1) == masked(own.0, own.1)
}

fn port_of(options: &options::WireGuardPeer) -> u16 {
    match options.port {
        0 => 51820,
        port => port,
    }
}

/// An interface name from the endpoint's tag when none is given.
fn interface_name(tag: &str) -> String {
    let cleaned: String = tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect();
    let mut name = format!("wg-{cleaned}");
    name.truncate(15);
    name
}

fn peer(options: &options::WireGuardPeer) -> Result<PeerConfig, String> {
    let public = ours_wireguard::keys::decode(&options.public_key)
        .map_err(|error| format!("public_key: {error}"))?;
    // wireguard-go refuses to shake hands with such a key: anyone could answer as the peer.
    if ours_wireguard::noise::low_order(&public) {
        return Err("public_key: a key of low order is no peer's".to_string());
    }
    let psk = if options.pre_shared_key.is_empty() {
        [0; 32]
    } else {
        ours_wireguard::keys::decode(&options.pre_shared_key)
            .map_err(|error| format!("pre_shared_key: {error}"))?
    };
    // A domain is looked up once the endpoint runs, through the `dns` section.
    let endpoint = options
        .address
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port_of(options)));
    let persistent_keepalive = awg::range(
        "persistent_keepalive_interval",
        &options.persistent_keepalive_interval,
    )?;
    let reserved = match &options.reserved.0 {
        None => None,
        Some(bytes) if bytes.iter().all(|byte| *byte == 0) => None,
        Some(bytes) => Some(
            <[u8; 3]>::try_from(bytes.as_slice())
                .map_err(|_| "reserved: three bytes".to_string())?,
        ),
    };
    let allowed_ips = options
        .allowed_ips
        .0
        .iter()
        .map(|prefix| {
            prefix
                .0
                .addr
                .to_std()
                .map(|address| (address, prefix.0.bits))
                .ok_or_else(|| format!("allowed_ips: {} is no address", prefix.0))
        })
        .collect::<Result<_, _>>()?;
    Ok(PeerConfig {
        public,
        psk,
        endpoint,
        allowed_ips,
        persistent_keepalive,
        reserved,
    })
}

/// The negotiation `ciphers` asks for, and whether the kernel modules speak it: when it is unset
/// or ChaCha20-Poly1305 alone. Unset is ChaCha20-Poly1305 first, then AES-GCM-256 where this CPU
/// has AES instructions.
#[cfg(feature = "ciphers")]
fn parse_ciphers(names: &[String], aes_accelerated: bool) -> Result<(Ciphers, bool), String> {
    if names.is_empty() {
        return Ok((Ciphers::default_for(aes_accelerated), true));
    }
    let list = names
        .iter()
        .map(|name| {
            Cipher::from_name(name).ok_or_else(|| {
                format!(
                    "ciphers: `{name}`: one of {}",
                    Cipher::ALL.map(Cipher::name).join(", ")
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let ciphers = Ciphers::new(&list).map_err(|error| format!("ciphers: {error}"))?;
    let chacha_only = list == [Cipher::ChaCha20Poly1305];
    Ok((ciphers, chacha_only))
}

/// The negotiation of `ciphers`, whether the kernel modules speak it, and whether it offers AES
/// on a CPU without AES instructions.
#[cfg(feature = "ciphers")]
fn negotiation(names: &[String]) -> Result<(Arc<dyn Negotiation>, bool, bool), String> {
    let aes_accelerated = ciphers::aes_accelerated();
    let (ciphers, chacha_only) = parse_ciphers(names, aes_accelerated)?;
    let slow_aes = !aes_accelerated && ciphers.list().iter().any(|cipher| cipher.is_aes());
    Ok((Arc::new(ciphers), chacha_only, slow_aes))
}

/// Without negotiation a session is ChaCha20-Poly1305's, which `ciphers` may name alone.
#[cfg(not(feature = "ciphers"))]
fn negotiation(names: &[String]) -> Result<(Arc<dyn Negotiation>, bool, bool), String> {
    match names {
        [] => Ok((Arc::new(ours_wireguard::ext::Vanilla), true, false)),
        [name] if name.trim().eq_ignore_ascii_case("chacha20-poly1305") => Ok((Arc::new(ours_wireguard::ext::Vanilla), true, false)),
        _ => Err("ciphers: this build negotiates no transport cipher (cargo feature `ciphers`), only chacha20-poly1305 is taken".to_string()),
    }
}

/// Why the kernel modules cannot run this endpoint, if they cannot.
fn kernel_obstacle(
    options: &WireGuardEndpointOptions,
    chacha_only: bool,
    bind_interface: bool,
    awg: &awg::Parsed,
    peers: &[PeerConfig],
) -> Option<String> {
    if let Some(obstacle) = &awg.obstacle {
        return Some(obstacle.clone());
    }
    if let Some(index) = peers.iter().position(|peer| {
        peer.persistent_keepalive
            .is_some_and(|range| range.last > u32::from(u16::MAX))
    }) {
        return Some(format!(
            "peers[{index}].persistent_keepalive_interval: the kernel modules take at most 65535"
        ));
    }
    if !chacha_only {
        return Some("ciphers: the kernel modules speak only chacha20-poly1305".to_string());
    }
    if let Some(index) = options.peers.iter().position(|peer| {
        peer.reserved
            .0
            .as_ref()
            .is_some_and(|bytes| bytes.iter().any(|byte| *byte != 0))
    }) {
        return Some(format!(
            "peers[{index}].reserved: the kernel modules send no reserved bytes"
        ));
    }
    if bind_interface {
        return Some(
            "dial.bind_interface: the kernel modules cannot bind their socket to an interface"
                .to_string(),
        );
    }
    None
}

/// The module `mode` takes, `None` for userspace.
fn choose(
    tag: &str,
    options: &WireGuardEndpointOptions,
    awg: bool,
    obstacle: Option<String>,
) -> Result<Option<(Kind, ours_net_info::genl::Family)>, String> {
    match options.mode.as_str() {
        "" | "userspace" => Ok(None),
        "kernel" => match obstacle {
            Some(obstacle) => Err(format!("mode `kernel`: {obstacle}")),
            None => kernel::module(awg)
                .map(Some)
                .map_err(|error| format!("mode `kernel`: {error}")),
        },
        "auto" => {
            let chosen = match obstacle {
                Some(obstacle) => Err(obstacle),
                None => kernel::module(awg),
            };
            match chosen {
                Ok((kind, family)) => {
                    info!(
                        "endpoint/{TYPE}[{tag}]: mode auto: kernel, module {}",
                        kind.name()
                    );
                    Ok(Some((kind, family)))
                }
                Err(reason) => {
                    info!("endpoint/{TYPE}[{tag}]: mode auto: userspace, {reason}");
                    Ok(None)
                }
            }
        }
        other => Err(format!(
            "mode: `{other}`: one of `kernel`, `userspace`, `auto`"
        )),
    }
}

/// What a process that died left of the interfaces it ran in kernel mode: see `ours clean`.
pub fn clean() -> std::io::Result<Vec<String>> {
    kernel::clean()
}

pub fn build(
    tag: &str,
    blocks: &ours_api::config::Blocks,
    cx: &ours_api::Context<'_>,
) -> Result<ours_api::Endpoint, String> {
    let options: &WireGuardEndpointOptions = blocks.protocol()?;
    for warning in &options.warnings {
        warn!("endpoint/{TYPE}[{tag}]: {warning}");
    }
    let (negotiation, chacha_only, slow_aes) = negotiation(&options.ciphers.0)?;
    let awg = awg::parse(options.awg.as_ref())?;
    let private = ours_wireguard::keys::decode(&options.private_key)
        .map_err(|error| format!("private_key: {error}"))?;
    let addresses: Vec<(IpAddr, u8)> = options
        .address
        .0
        .iter()
        .map(|prefix| {
            prefix
                .0
                .addr
                .to_std()
                .map(|address| (address, prefix.0.bits))
                .ok_or_else(|| format!("address: {} is no address", prefix.0))
        })
        .collect::<Result<_, _>>()?;
    if addresses.is_empty() {
        return Err("address: at least one is required".to_string());
    }
    let mut peers = options
        .peers
        .iter()
        .enumerate()
        .map(|(index, options)| peer(options).map_err(|error| format!("peers[{index}]: {error}")))
        .collect::<Result<Vec<_>, _>>()?;
    let dial = ours_config::dial::options(blocks);
    let resolver = dial
        .dialer
        .domain_resolver
        .as_ref()
        .map(ours_config::options::resolver);
    let mut names: Vec<_> = options
        .peers
        .iter()
        .map(|options| match options.address.as_str() {
            "" => None,
            host => resolve::Name::of(host, port_of(options), cx.dns, resolver.clone()),
        })
        .collect();
    let detour = (!dial.detour.is_empty()).then(|| detour::Detour::new(&dial.detour));
    let table = cx.services.get::<ours_api::DialTable>();
    if let Some(detour) = &detour {
        if let Some(table) = &table {
            detour.set_table(table);
        }
        for (peer, name) in peers.iter_mut().zip(&mut names) {
            // The detour looks the domain up itself, on each connection it opens.
            let endpoint = match (name.take(), peer.endpoint) {
                (Some(name), _) => Destination::Domain(name.host.as_str().into(), name.port),
                (None, Some(endpoint)) => Destination::Socket(endpoint),
                (None, None) => continue,
            };
            peer.endpoint = Some(detour.bridge(endpoint)?);
        }
    }
    let wire = awg.wire()?;
    if wire.is_some()
        && let Some(index) = peers.iter().position(|peer| peer.reserved.is_some())
    {
        return Err(format!(
            "peers[{index}].reserved: AmneziaWG's message types leave no reserved bytes"
        ));
    }
    let wire: Arc<dyn Wire> = wire.unwrap_or_else(|| Arc::new(Plain));
    let people = peers
        .iter()
        .zip(&options.peers)
        .filter(|(_, options)| options.enabled())
        .map(|(peer, options)| {
            let client = options.address.is_empty();
            (peer.public, (options.name.clone(), client))
        })
        .collect();
    // A disabled peer is checked as the others are; the device does not know it.
    let (served, names): (Vec<PeerConfig>, Vec<_>) = peers
        .iter()
        .cloned()
        .zip(names)
        .zip(&options.peers)
        .filter(|(_, options)| options.enabled())
        .map(|(served, _)| served)
        .unzip();
    let device =
        Device::new(private, &served, wire, negotiation)?.with_timings(awg.timings.clone());
    // The wireguard module takes one keepalive interval, not a range.
    let needs_awg = awg.kernel.is_some()
        || peers.iter().any(|peer| {
            peer.persistent_keepalive
                .is_some_and(|range| range.first != range.last)
        });
    let obstacle = match detour {
        Some(_) => {
            Some("dial.detour: the kernel modules send from a socket of their own".to_string())
        }
        None => kernel_obstacle(
            options,
            chacha_only,
            !dial.dialer.bind_interface.is_empty(),
            &awg,
            &peers,
        ),
    };
    let module = choose(tag, options, needs_awg, obstacle)?;
    if module.is_none() && slow_aes {
        warn!(
            "endpoint/{TYPE}[{tag}]: ciphers: this CPU has no AES instructions, chacha20-poly1305 is faster here"
        );
    }
    let listen = listen::parse(&options.listen)?;
    let name = if options.name.is_empty() {
        interface_name(tag)
    } else {
        options.name.clone()
    };
    let socket = SocketOptions {
        bind_interface: Some(dial.dialer.bind_interface.clone()).filter(|name| !name.is_empty()),
        routing_mark: if dial.dialer.routing_mark.0 != 0 {
            dial.dialer.routing_mark.0
        } else {
            cx.default_mark
        },
        own_mark: ours_config::options::own_mark(cx.services),
        ..SocketOptions::default()
    };
    let tunnel = DialOptions {
        socket: SocketOptions {
            bind_interface: Some(name.clone()),
            inet4_bind_address: addresses.iter().find_map(|(address, _)| match address {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            }),
            inet6_bind_address: addresses.iter().find_map(|(address, _)| match address {
                IpAddr::V6(v6) => Some(*v6),
                IpAddr::V4(_) => None,
            }),
            // A datagram larger than the tunnel's MTU goes in fragments, as through any interface;
            // with DF the kernel refuses it (EMSGSIZE) and it is lost.
            udp_fragment: true,
            ..SocketOptions::default()
        },
        ..DialOptions::default()
    };
    let udp_timeout = u64::try_from(options.udp_timeout.0)
        .ok()
        .filter(|nanos| *nanos > 0)
        .map_or(UDP_TIMEOUT, Duration::from_nanos);
    let mtu = if options.mtu == 0 {
        DEFAULT_MTU
    } else {
        options.mtu
    };
    let routes: Vec<(IpAddr, u8)> = served
        .iter()
        .flat_map(|peer| {
            peer.allowed_ips
                .iter()
                .map(|(address, prefix)| (masked(*address, *prefix), *prefix))
        })
        .collect();
    let kernel = module.map(|(kind, family)| kernel::Plan {
        name: name.clone(),
        kind,
        family,
        private_key: private,
        listen_port: options.listen_port,
        fwmark: socket.routing_mark,
        peers: served
            .iter()
            .map(|peer| ours_net_info::wireguard::Peer {
                public_key: peer.public,
                flags: 0,
                preshared_key: Some(peer.psk).filter(|psk| *psk != [0; 32]),
                endpoint: peer.endpoint,
                persistent_keepalive: peer
                    .persistent_keepalive
                    .map(|range| (range.first as u16, range.last as u16)),
                allowed_ips: peer.allowed_ips.clone(),
            })
            .collect(),
        awg: awg.kernel.clone(),
        mtu,
        routes: routes
            .iter()
            .copied()
            .filter(|route| !addresses.iter().any(|own| covers(*own, *route)))
            .collect(),
        addresses: addresses.clone(),
    });
    let tag: Arc<str> = tag.into();
    let own = addresses.iter().map(|(address, _)| *address).collect();
    let nat = Arc::new(nat::Nat::new(own, udp_timeout));
    let dialer =
        ours_config::dial::dialers(cx.services)?.dialer(&tag, tunnel, Some(Arc::clone(cx.dns)));
    if let Some(table) = &table {
        dialer.set_table(table);
    }
    let endpoint = Arc::new(WireGuard {
        name,
        mtu,
        routes,
        addresses,
        listen_port: options.listen_port,
        identity: (!options.listen.is_empty() || options.listen_port != 0).then(|| {
            SocketIdentity {
                address: options.listen.clone(),
                port: options.listen_port,
                ..SocketIdentity::default()
            }
        }),
        socket,
        udp_timeout,
        shared: Arc::new(io::Shared::new(
            Arc::clone(&tag),
            Arc::new(device),
            nat,
            names,
            mtu as usize,
        )),
        udp_nat: UdpNat::new(UdpNatConfig {
            mapping: options.udp_mapping,
            filtering: options.udp_filtering,
            max_flows: usize::try_from(if options.udp_nat_max == 0 {
                ours_api::options::UDP_NAT_MAX
            } else {
                options.udp_nat_max
            })
            .unwrap_or(usize::MAX),
        }),
        dialer,
        tag,
        kernel,
        listen,
        detour,
        running: Mutex::default(),
        clock: ours_config::options::clock(cx.services),
        people,
    });
    Ok(ours_api::Endpoint {
        inbound: Arc::clone(&endpoint) as Arc<dyn Inbound>,
        outbound: endpoint,
    })
}

impl WireGuard {
    fn running(&self) -> std::sync::MutexGuard<'_, Running> {
        lock(&self.running)
    }

    /// The device's queue for this shard, creating the device on the first.
    fn queue(&self, running: &mut Running) -> std::io::Result<OwnedFd> {
        if let Some(first) = running.first_queue.take() {
            return Ok(first);
        }
        match &running.device {
            Some(device) => tun::queue(device),
            None => {
                let routes: Vec<(IpAddr, u8)> = self
                    .routes
                    .iter()
                    .copied()
                    .filter(|(address, prefix)| {
                        !self
                            .addresses
                            .iter()
                            .any(|own| covers(*own, (*address, *prefix)))
                    })
                    .collect();
                let (queue, device) = tun::create(&self.name, self.mtu, &self.addresses, &routes)?;
                info!(
                    "endpoint/{TYPE}[{}]: interface {} up",
                    self.tag, device.name
                );
                running.device = Some(device);
                Ok(queue)
            }
        }
    }

    /// The UDP socket to the peers for one shard; the shards share its port.
    fn peer_socket(&self, running: &mut Running) -> std::io::Result<(UdpSocket, bool)> {
        let options = SocketOptions {
            reuse_port: true,
            ..self.socket.clone()
        };
        let port = if running.port != 0 {
            running.port
        } else {
            self.listen_port
        };
        let (socket, v6) = if self.detour.is_some() {
            // Only the bridges talk to it: the interface and mark are the detour's business.
            let options = SocketOptions {
                reuse_port: true,
                own_mark: self.socket.own_mark.clone(),
                ..SocketOptions::default()
            };
            (
                ours_net_sys::udp_listener_handed(
                    SocketAddr::new(detour::LOOPBACK.into(), port),
                    &options,
                )?
                .0,
                false,
            )
        } else {
            match ours_net_sys::udp_listener_handed(
                SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port),
                &options,
            ) {
                Ok((socket, _)) => (socket, true),
                Err(_) => (
                    ours_net_sys::udp_listener_handed(
                        SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), port),
                        &options,
                    )?
                    .0,
                    false,
                ),
            }
        };
        running.port = socket.local_addr()?.port();
        let _ = ours_net_sys::udp::enable_gro(&socket);
        ours_net_sys::widen_receive_buffer(&socket, 8 << 20);
        let _ = rustix::net::sockopt::set_socket_send_buffer_size(&socket, 8 << 20);
        Ok((socket, v6))
    }

    /// The listeners what peers open reaches, on the endpoint's first address of each family.
    fn listeners(
        &self,
        dispatcher: &Arc<dyn Dispatch>,
        tasks: &mut Vec<JoinHandle<()>>,
    ) -> std::io::Result<()> {
        for v6 in [false, true] {
            let Some(address) = self.shared.nat.address(v6) else {
                continue;
            };
            let options = SocketOptions {
                bind_interface: Some(self.name.clone()),
                own_mark: self.socket.own_mark.clone(),
                // Replies past the tunnel's MTU go in fragments, as the tunnel's dialer sends.
                udp_fragment: true,
                ..SocketOptions::default()
            };
            let (tcp, _) =
                ours_net_sys::tcp_listener_handed(SocketAddr::new(address, 0), &options)?;
            let (udp, _) =
                ours_net_sys::udp_listener_handed(SocketAddr::new(address, 0), &options)?;
            self.shared
                .nat
                .listen(v6, tcp.local_addr()?.port(), udp.local_addr()?.port());
            tasks.push(ours_api::task::spawn(accept(
                tcp,
                Arc::clone(&self.tag),
                Arc::clone(&self.shared.nat),
                Arc::clone(dispatcher),
            )));
            tasks.push(ours_api::task::spawn(receive(
                Arc::new(udp),
                Arc::clone(&self.tag),
                Arc::clone(&self.shared.nat),
                Arc::clone(&self.udp_nat),
                self.udp_timeout,
                Arc::clone(dispatcher),
            )));
        }
        Ok(())
    }
}

async fn accept(
    listener: TcpListener,
    tag: Arc<str>,
    nat: Arc<nat::Nat>,
    dispatcher: Arc<dyn Dispatch>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                error!("endpoint/{TYPE}[{tag}]: accept: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(flow) = nat.flow(nat::TCP, peer) else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let metadata = Metadata::new(
            Arc::clone(&tag),
            TYPE,
            Network::Tcp,
            flow.source,
            flow.destination.into(),
        );
        let dispatcher = Arc::clone(&dispatcher);
        ours_runtime::balance::spawn_accepted(stream, move |stream| async move {
            dispatcher.route_stream(Stream::Tcp(stream), metadata)
        });
    }
}

async fn receive(
    socket: Arc<UdpSocket>,
    tag: Arc<str>,
    nat: Arc<nat::Nat>,
    udp_nat: Arc<UdpNat>,
    timeout: Duration,
    dispatcher: Arc<dyn Dispatch>,
) {
    let mut receiver = ours_net_sys::batch::Receiver::default();
    loop {
        let (packet, meta) = match receiver.recv(&socket).await {
            Ok(received) => received,
            Err(error) => {
                error!("endpoint/{TYPE}[{tag}]: receive: {error}");
                continue;
            }
        };
        let Some(flow) = nat.flow(nat::UDP, meta.source) else {
            continue;
        };
        let via = meta.source;
        let socket = Arc::clone(&socket);
        let reply = move || Box::new(Reply { socket, via }) as Box<dyn ReplySender>;
        if let Some(conn) = udp_nat.push(flow.source, flow.destination.into(), packet, reply) {
            let metadata = Metadata::new(
                Arc::clone(&tag),
                TYPE,
                Network::Udp,
                flow.source,
                flow.destination.into(),
            );
            dispatcher.route_packet(conn, metadata, timeout);
        }
    }
}

/// Replies of a flow go back through the listener to the port the table gave it; the device
/// rewrites them to come from where the peer sent to.
struct Reply {
    socket: Arc<UdpSocket>,
    via: SocketAddr,
}

impl ReplySender for Reply {
    fn send_reply(
        &mut self,
        packet: ours_bufpool::Buf,
        _from: &ours_api::Destination,
        _to: SocketAddr,
    ) -> std::io::Result<()> {
        ours_net_sys::udp::send_one(&self.socket, &packet, self.via)
    }
}

impl WireGuard {
    /// Kernel mode: the interface on the first shard, and on each the listeners that what peers
    /// open is taken to.
    fn start_kernel(
        &self,
        plan: &kernel::Plan,
        dispatcher: &Arc<dyn Dispatch>,
    ) -> std::io::Result<()> {
        let mut running = self.running();
        if running.link.is_none() {
            let link = kernel::acquire(plan)?;
            info!(
                "endpoint/{TYPE}[{}]: interface {} up, module {}",
                self.tag,
                link.name,
                plan.kind.name()
            );
            running.link = Some(link);
        }
        let first = running.ports.is_none();
        let mut ports = running
            .ports
            .unwrap_or(kernel::Ports { v4: None, v6: None });
        let mut tasks = Vec::new();
        for v6 in [false, true] {
            let Some(address) = self.shared.nat.address(v6) else {
                continue;
            };
            let slot = if v6 { &mut ports.v6 } else { &mut ports.v4 };
            let (tcp_port, udp_port) = slot.unwrap_or((0, 0));
            let options = SocketOptions {
                bind_interface: Some(self.name.clone()),
                reuse_port: true,
                own_mark: self.socket.own_mark.clone(),
                // Replies past the tunnel's MTU go in fragments, as the tunnel's dialer sends.
                udp_fragment: true,
                ..SocketOptions::default()
            };
            let (tcp, _) = ours_net_sys::tproxy::tcp_listener_handed(
                SocketAddr::new(address, tcp_port),
                &options,
            )?;
            let (udp, _) = ours_net_sys::tproxy::udp_socket_handed(
                SocketAddr::new(address, udp_port),
                &options,
            )?;
            *slot = Some((tcp.local_addr()?.port(), udp.local_addr()?.port()));
            let replies = SocketOptions {
                bind_interface: Some(self.name.clone()),
                own_mark: self.socket.own_mark.clone(),
                ..SocketOptions::default()
            };
            tasks.push(ours_api::task::spawn(ours_relay::tproxy::accept(
                tcp,
                Arc::clone(&self.tag),
                TYPE,
                Arc::clone(dispatcher),
                SocketOptions {
                    own_mark: self.socket.own_mark.clone(),
                    ..SocketOptions::default()
                },
            )));
            tasks.push(ours_api::task::spawn(ours_relay::tproxy::receive(
                udp,
                Arc::clone(&self.tag),
                TYPE,
                self.udp_timeout,
                replies,
                Arc::clone(&self.udp_nat),
                Arc::clone(dispatcher),
            )));
        }
        if first {
            kernel::capture(&self.name, ports).send()?;
            let link = running.link.as_ref().expect("acquired above");
            // Without `listen_port` the module chose one.
            let port = match plan.listen_port {
                0 => ours_net_info::wireguard::get(plan.family, link.index)?.listen_port,
                port => port,
            };
            if self.shared.names.iter().any(Option::is_some) {
                tasks.push(ours_api::task::spawn(kernel::refresh(
                    Arc::clone(&self.tag),
                    plan.clone(),
                    link.index,
                    self.shared.names.clone(),
                )));
            }
            info!(
                "endpoint/{TYPE}[{}]: listening on UDP port {port}",
                self.tag
            );
            running.filter = Some(listen::Filter::start(
                &format!("endpoint/{TYPE}[{}]", self.tag),
                &self.name,
                port,
                &self.listen,
            )?);
        }
        running.ports = Some(ports);
        running.tasks.extend(tasks);
        Ok(())
    }
}

impl Inbound for WireGuard {
    /// The addresses the peers' connections were rewritten to are known to this one alone.
    fn carries_connections(&self) -> bool {
        true
    }

    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.identity.clone()
    }

    fn networks(&self) -> ours_api::Networks {
        ours_api::Networks::UDP
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        _sockets: &Handover,
    ) -> std::io::Result<()> {
        if let Some(plan) = &self.kernel {
            return self.start_kernel(plan, &dispatcher);
        }
        let mut running = self.running();
        let queue = self.queue(&mut running)?;
        // `register`, which replaces `new`, is unsafe, and the workspace forbids unsafe code; an
        // `OwnedFd` keeps what it asks.
        #[allow(deprecated, reason = "the replacement requires unsafe code")]
        let tun = Arc::new(AsyncFd::new(queue)?);
        let (socket, v6) = self.peer_socket(&mut running)?;
        let socket = Arc::new(socket);
        let mut tasks = Vec::new();
        if running.tasks.is_empty() {
            let device = &self.shared.device;
            let previous = lock(&DEVICES).insert(self.name.clone(), Arc::downgrade(device));
            if let Some(previous) = previous.and_then(|device| device.upgrade())
                && !Arc::ptr_eq(&previous, device)
            {
                device.resume(&previous);
            }
            *lock(&self.shared.first) = Some((Arc::clone(&socket), v6));
            self.listeners(&dispatcher, &mut tasks)?;
            tasks.push(ours_api::task::spawn(io::timers(Arc::clone(&self.shared))));
            match &self.detour {
                Some(detour) => {
                    tasks.extend(detour.start(&self.tag)?);
                    info!(
                        "endpoint/{TYPE}[{}]: peers through outbound {}",
                        self.tag, detour.tag
                    );
                }
                None => {
                    info!(
                        "endpoint/{TYPE}[{}]: listening on UDP port {}",
                        self.tag, running.port
                    );
                    running.filter = Some(listen::Filter::start(
                        &format!("endpoint/{TYPE}[{}]", self.tag),
                        &self.name,
                        running.port,
                        &self.listen,
                    )?);
                }
            }
        }
        tasks.push(ours_api::task::spawn(io::from_tun(
            Arc::clone(&self.shared),
            Arc::clone(&tun),
            Arc::clone(&socket),
            v6,
        )));
        // Under a CPU quota of one CPU the shards cannot open in parallel, and handing batches
        // between them would only add wakeups.
        let parallel = std::thread::available_parallelism().is_ok_and(|cpus| cpus.get() > 1);
        if shard.count > 1 && parallel {
            let pipeline = Arc::clone(
                running
                    .pipeline
                    .get_or_insert_with(|| Arc::new(io::Pipeline::new(shard.count))),
            );
            tasks.push(ours_api::task::spawn(io::receive_into(
                Arc::clone(&self.shared),
                Arc::clone(&pipeline),
                Arc::clone(&socket),
            )));
            tasks.push(ours_api::task::spawn(io::open_from(
                Arc::clone(&self.shared),
                pipeline,
                socket,
                tun,
                v6,
            )));
        } else {
            tasks.push(ours_api::task::spawn(io::from_udp(
                Arc::clone(&self.shared),
                socket,
                tun,
                v6,
            )));
        }
        running.tasks.extend(tasks);
        Ok(())
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        let tasks: Vec<_> = std::mem::take(&mut self.running().tasks);
        tasks.iter().for_each(JoinHandle::abort);
        let mut running = self.running();
        running.device = None;
        running.first_queue = None;
        running.port = 0;
        running.pipeline = None;
        running.ports = None;
        running.filter = None;
        if let Some(link) = running.link.take() {
            kernel::release(&link);
        }
        drop(running);
        Box::pin(async move {
            for task in tasks {
                let _ = task.await;
            }
        })
    }
}

impl Outbound for WireGuard {
    fn kind(&self) -> &'static str {
        TYPE
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn status(&self) -> Option<ours_json::Value> {
        use ours_json::{Member, Node, Value};
        use std::time::{SystemTime, UNIX_EPOCH};
        let unix_ms = |at: SystemTime| {
            at.duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_millis() as u64)
        };
        let peer = |key: &[u8; 32],
                    endpoint: Option<SocketAddr>,
                    handshake: Option<SystemTime>,
                    (tx, rx): (u64, u64)| {
            let (name, client) = self.people.get(key).cloned().unwrap_or_default();
            Node::new(Value::Object(vec![
                Member::new(
                    "public_key",
                    Value::String(ours_wireguard::keys::encode(key)),
                ),
                Member::new("name", Value::String(name)),
                Member::new("client", Value::Bool(client)),
                Member::new(
                    "endpoint",
                    endpoint.map_or(Value::Null, |at| Value::String(at.to_string())),
                ),
                Member::new(
                    "handshake_ms",
                    handshake.map_or(Value::Null, |at| Value::Number(unix_ms(at).into())),
                ),
                Member::new("tx", Value::Number(tx.into())),
                Member::new("rx", Value::Number(rx.into())),
            ]))
        };
        let peers: Vec<Node> = match &self.kernel {
            Some(plan) => {
                let index = self.running().link.as_ref().map(|link| link.index);
                match index {
                    Some(index) => ours_net_info::wireguard::get(plan.family, index)
                        .ok()?
                        .peers
                        .iter()
                        .map(|state| {
                            let (seconds, nanos) = state.last_handshake;
                            let handshake = (seconds > 0)
                                .then(|| UNIX_EPOCH + Duration::new(seconds as u64, nanos as u32));
                            peer(
                                &state.public_key,
                                state.endpoint,
                                handshake,
                                (state.tx_bytes, state.rx_bytes),
                            )
                        })
                        .collect(),
                    None => Vec::new(),
                }
            }
            None => self
                .shared
                .device
                .peers
                .iter()
                .map(|state| {
                    let handshake = state
                        .handshake()
                        .and_then(|at| self.clock.now().checked_sub(at.elapsed()));
                    peer(state.public(), state.endpoint(), handshake, state.traffic())
                })
                .collect(),
        };
        Some(Value::Object(vec![
            Member::new(
                "mode",
                Value::String(
                    if self.kernel.is_some() {
                        "kernel"
                    } else {
                        "userspace"
                    }
                    .into(),
                ),
            ),
            Member::new("interface", Value::String(self.name.clone())),
            Member::new("mtu", Value::Number(u64::from(self.mtu).into())),
            Member::new("peers", Value::Array(peers)),
        ]))
    }

    fn connect_stream<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Stream>> {
        self.dialer.stream(metadata)
    }

    fn connect_packet<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn PacketConn>>> {
        self.dialer.packet(metadata)
    }
}

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "wireguard",
    requires: &["dial"],
    provides: &[
        ours_api::Provide::Blocks {
            section: "endpoints",
            key: "wireguard",
            blocks: &["dial"],
        },
        ours_api::Provide::Endpoint {
            key: "wireguard",
            decode,
            build,
        },
        ours_api::Provide::Schema {
            name: "endpoints.wireguard",
            schema: |_| {
                ours_config::schema::block(
                    ours_config::schema::fields_of::<WireGuardEndpointOptions>(&[]),
                )
            },
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::*;
    use ours_codec::types::ByteSlice;

    fn options(mode: &str) -> WireGuardEndpointOptions {
        WireGuardEndpointOptions {
            mode: mode.to_string(),
            peers: vec![options::WireGuardPeer::default()],
            ..WireGuardEndpointOptions::default()
        }
    }

    #[test]
    fn a_peer_key_of_low_order_is_refused() {
        let with = |public_key: &str| {
            peer(&options::WireGuardPeer {
                public_key: public_key.to_string(),
                ..options::WireGuardPeer::default()
            })
        };
        let error = with("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap_err();
        assert!(error.contains("low order"), "{error}");
        assert!(with("xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=").is_ok());
    }

    #[test]
    fn what_the_kernel_modules_lack_is_named() {
        let plain = options("kernel");
        assert_eq!(
            kernel_obstacle(&plain, true, false, &awg::Parsed::default(), &[]),
            None
        );
        assert!(
            kernel_obstacle(&plain, false, false, &awg::Parsed::default(), &[])
                .unwrap()
                .starts_with("ciphers:")
        );
        assert!(
            kernel_obstacle(&plain, true, true, &awg::Parsed::default(), &[])
                .unwrap()
                .starts_with("dial.bind_interface:")
        );
        let mut reserved = options("kernel");
        reserved.peers[0].reserved = ByteSlice(Some(vec![1, 2, 3]));
        assert!(
            kernel_obstacle(&reserved, true, false, &awg::Parsed::default(), &[])
                .unwrap()
                .starts_with("peers[0].reserved:")
        );
        reserved.peers[0].reserved = ByteSlice(Some(vec![0, 0, 0]));
        assert_eq!(
            kernel_obstacle(&reserved, true, false, &awg::Parsed::default(), &[]),
            None
        );
        #[cfg(feature = "awg")]
        {
            let tags = options::AwgOptions {
                i1: "<b 0x01><dz 4>".into(),
                ..options::AwgOptions::default()
            };
            let parsed = awg::parse(Some(&tags)).unwrap();
            assert!(
                kernel_obstacle(&plain, true, false, &parsed, &[])
                    .unwrap()
                    .starts_with("awg.i1:")
            );
        }
        let long = PeerConfig {
            persistent_keepalive: Some(ours_wireguard::range::Range {
                first: 10,
                last: 70_000,
            }),
            ..PeerConfig::default()
        };
        assert!(
            kernel_obstacle(&plain, true, false, &awg::Parsed::default(), &[long])
                .unwrap()
                .starts_with("peers[0].persistent_keepalive_interval:")
        );
    }

    #[cfg(feature = "ciphers")]
    #[test]
    fn ciphers_are_names_and_chacha_alone_is_the_kernels() {
        let names = |list: &[&str]| list.iter().map(|name| name.to_string()).collect::<Vec<_>>();
        let parsed = |list: &[&str], aes| {
            parse_ciphers(&names(list), aes)
                .map(|(ciphers, kernel)| (ciphers.list().to_vec(), kernel))
        };
        assert_eq!(
            parsed(&[], false),
            Ok((vec![Cipher::ChaCha20Poly1305], true))
        );
        assert_eq!(
            parsed(&[], true),
            Ok((vec![Cipher::ChaCha20Poly1305, Cipher::AesGcm256], true))
        );
        assert_eq!(
            parsed(&["chacha20-poly1305"], true),
            Ok((vec![Cipher::ChaCha20Poly1305], true))
        );
        assert_eq!(
            parsed(&["aes-gcm-256", "chacha20-poly1305"], false),
            Ok((vec![Cipher::AesGcm256, Cipher::ChaCha20Poly1305], false))
        );
        assert!(parsed(&["aes-gcm-256", "aes-gcm-256"], true).is_err());
        assert!(parsed(&["aes-128-gcm"], true).is_err());
        assert!(
            parsed(
                &[
                    "aes-gcm-128",
                    "aes-gcm-256",
                    "chacha20-poly1305",
                    "aes-gcm-128"
                ],
                true
            )
            .is_err()
        );
    }

    #[test]
    fn a_changed_config_file_changes_the_endpoint() {
        let path = std::env::temp_dir().join(format!("ours-wg-decode-{}.conf", std::process::id()));
        let node = ours_json::parse(
            format!(
                r#"{{"config_file": "{}", "mode": "userspace"}}"#,
                path.display()
            )
            .as_bytes(),
        )
        .unwrap();
        let key = ours_wireguard::keys::encode(&[7; 32]);
        std::fs::write(
            &path,
            format!("[Interface]\nPrivateKey = {key}\nListenPort = 1000\n"),
        )
        .unwrap();
        let first = decode(&node).unwrap().canonical;
        std::fs::write(
            &path,
            format!("[Interface]\nPrivateKey = {key}\nListenPort = 1001\n"),
        )
        .unwrap();
        let second = decode(&node).unwrap();
        assert_ne!(first, second.canonical);
        let options = second
            .value
            .downcast_ref::<WireGuardEndpointOptions>()
            .unwrap();
        assert_eq!(
            (options.listen_port, options.mode.as_str()),
            (1001, "userspace")
        );
        std::fs::write(&path, "[Interface]\nListenPort = x\n").unwrap();
        let error = decode(&node).err().unwrap().to_string();
        std::fs::remove_file(&path).unwrap();
        assert!(
            error.contains(&format!("{}:2: ListenPort", path.display())),
            "{error}"
        );
    }

    #[test]
    fn kernel_mode_fails_where_auto_falls_back() {
        let obstacle =
            || Some("ciphers: the kernel modules speak only chacha20-poly1305".to_string());
        assert_eq!(
            choose("wg", &options("kernel"), false, obstacle()),
            Err(
                "mode `kernel`: ciphers: the kernel modules speak only chacha20-poly1305"
                    .to_string()
            )
        );
        assert_eq!(choose("wg", &options("auto"), false, obstacle()), Ok(None));
        assert_eq!(choose("wg", &options(""), false, None), Ok(None));
        assert!(choose("wg", &options("tun"), false, None).is_err());
    }
}
