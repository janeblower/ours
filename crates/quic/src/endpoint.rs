//! Endpoints: a client's over this proxy's dialer, a server's over a listening socket.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use ours_runtime::quic_budget::QuicWindowBudget;
use std::time::Duration;

use ours_api::udp::UdpDialer;
use ours_api::{Destination, Metadata};
use ours_config::options::QUICOptions;
use quinn::{
    AsyncUdpSocket, Endpoint, EndpointConfig, IdleTimeout, Runtime, TokioRuntime, TransportConfig,
    VarInt, WindowBudget,
};
use tokio::net::UdpSocket;

use crate::socket::Tunnel;
use ours_quinn_ext::{Hop, Obfs, ObfsSocket};

/// A socket to a server and the address quinn is to know the server by.
pub struct Dialed {
    pub socket: Arc<dyn AsyncUdpSocket>,
    pub remote: SocketAddr,
}

/// Opens the socket a connection to `metadata`'s destination runs on: the dialer's own UDP
/// socket, or the packet flow of its `detour`.
pub async fn dial(
    dialer: &dyn UdpDialer,
    metadata: &Metadata,
    obfs: Option<Arc<dyn Obfs>>,
) -> io::Result<Dialed> {
    let (addresses, port, _) = dialer.addresses(metadata).await?;
    let server = SocketAddr::new(
        *addresses
            .first()
            .ok_or_else(|| io::Error::other("no addresses"))?,
        port,
    );
    match dialer.udp_socket(server).await {
        Ok((udp, dual_stack)) => {
            ours_net_sys::widen_receive_buffer(&udp, RECEIVE_BUFFER);
            let remote = if dual_stack {
                ours_net_sys::to_dual_stack(server)
            } else {
                server
            };
            let socket: Arc<dyn AsyncUdpSocket> = match obfs {
                Some(obfs) => ObfsSocket::new(udp, obfs)?,
                None => TokioRuntime.wrap_udp_socket(udp.into_std()?)?,
            };
            Ok(Dialed { socket, remote })
        }
        Err(error) if error.kind() == io::ErrorKind::Unsupported => {
            let mut resolved = metadata.clone();
            resolved.destination = Destination::Socket(server);
            let conn = dialer.packet(&resolved).await?;
            Ok(Dialed {
                socket: Tunnel::new(conn, server, obfs),
                remote: server,
            })
        }
        Err(error) => Err(error),
    }
}

/// Connects over `socket`. With `zero_rtt` the connection is handed back before the handshake
/// is over, if a ticket of an earlier one allows.
pub async fn connect(
    socket: Arc<dyn AsyncUdpSocket>,
    remote: SocketAddr,
    config: quinn::ClientConfig,
    server_name: &str,
    zero_rtt: bool,
) -> io::Result<(Endpoint, quinn::Connection)> {
    let (endpoint, connection, _handshake) =
        connect_early(socket, remote, config, server_name, zero_rtt).await?;
    Ok((endpoint, connection))
}

/// [`connect`], with what ends when the handshake is over: until then a connection handed
/// back early has no keys to export.
pub async fn connect_early(
    socket: Arc<dyn AsyncUdpSocket>,
    remote: SocketAddr,
    config: quinn::ClientConfig,
    server_name: &str,
    zero_rtt: bool,
) -> io::Result<(Endpoint, quinn::Connection, Option<quinn::ZeroRttAccepted>)> {
    connect_on(
        crate::go::endpoint_config(false),
        socket,
        remote,
        config,
        server_name,
        zero_rtt,
    )
    .await
}

/// [`connect_early`] from an endpoint of `endpoint`'s configuration.
pub async fn connect_on(
    endpoint: EndpointConfig,
    socket: Arc<dyn AsyncUdpSocket>,
    remote: SocketAddr,
    config: quinn::ClientConfig,
    server_name: &str,
    zero_rtt: bool,
) -> io::Result<(Endpoint, quinn::Connection, Option<quinn::ZeroRttAccepted>)> {
    let endpoint =
        Endpoint::new_with_abstract_socket(endpoint, None, socket, Arc::new(TokioRuntime))?;
    let failed = |error: &dyn std::fmt::Display| {
        io::Error::other(format!("establish QUIC connection: {error}"))
    };
    let connecting = endpoint
        .connect_with(config, remote, server_name)
        .map_err(|error| failed(&error))?;
    let (connection, handshake) = match zero_rtt {
        true => match connecting.into_0rtt() {
            Ok((connection, accepted)) => (connection, Some(accepted)),
            Err(connecting) => (connecting.await.map_err(|error| failed(&error))?, None),
        },
        false => (connecting.await.map_err(|error| failed(&error))?, None),
    };
    Ok((endpoint, connection, handshake))
}

/// A server's endpoint on `udp`.
pub fn listen(
    udp: UdpSocket,
    config: quinn::ServerConfig,
    obfs: Option<Arc<dyn Obfs>>,
) -> io::Result<Endpoint> {
    ours_net_sys::widen_receive_buffer(&udp, RECEIVE_BUFFER);
    let socket: Arc<dyn AsyncUdpSocket> = match obfs {
        Some(obfs) => ObfsSocket::new(udp, obfs)?,
        None => TokioRuntime.wrap_udp_socket(udp.into_std()?)?,
    };
    Endpoint::new_with_abstract_socket(
        crate::go::endpoint_config(true),
        Some(config),
        socket,
        Arc::new(TokioRuntime),
    )
}

/// The transport parameters `options` set, over a protocol's defaults already in `config`, under
/// the window budget of the instance.
pub fn transport(
    config: &mut TransportConfig,
    options: &QUICOptions,
    budget: &QuicWindowBudget,
) -> Result<(), String> {
    let duration = |value: &ours_codec::types::Duration| {
        u64::try_from(value.as_nanos())
            .ok()
            .filter(|&nanos| nanos > 0)
            .map(Duration::from_nanos)
    };
    let window =
        |bytes: u64| VarInt::from_u64(bytes).map_err(|_| "receive window too large".to_string());
    crate::go::transport(config);
    // The windows start where quic-go's do, which its transport parameters show, and grow
    // towards the protocol's while they hold the peer back.
    config.initial_stream_receive_window(Some(VarInt::from_u32(INITIAL_STREAM_WINDOW)));
    config.initial_receive_window(Some(VarInt::from_u32(INITIAL_WINDOW)));
    // Under a shared budget: throttled CPU makes the round trip look long, and every shard's
    // connection would grow its windows to the maximum at once.
    config.receive_window_budget(Some(window_budget(budget)));
    if let Some(bytes) = options
        .http2
        .stream_receive_window
        .as_ref()
        .map(|bytes| bytes.value())
        .filter(|&bytes| bytes > 0)
    {
        // A window of the options is the window from the start, as `ApplyQUICOptions` sets it.
        config.stream_receive_window(window(bytes)?);
        config.initial_stream_receive_window(None);
    }
    if let Some(bytes) = options
        .http2
        .connection_receive_window
        .as_ref()
        .map(|bytes| bytes.value())
        .filter(|&bytes| bytes > 0)
    {
        config.receive_window(window(bytes)?);
        config.initial_receive_window(None);
    }
    if let Ok(streams) = u32::try_from(options.http2.max_concurrent_streams)
        && streams > 0
    {
        config.max_concurrent_bidi_streams(streams.into());
    }
    if let Some(period) = duration(&options.http2.keep_alive_period) {
        config.keep_alive_interval(Some(period));
    }
    if let Some(timeout) = duration(&options.http2.idle_timeout) {
        config.max_idle_timeout(Some(
            IdleTimeout::try_from(timeout).map_err(|_| "idle_timeout too large".to_string())?,
        ));
    }
    if let Ok(size) = u16::try_from(options.initial_packet_size)
        && size > 0
    {
        config.initial_mtu(size.max(1200));
        config.min_mtu(size.max(1200));
    }
    if options.disable_path_mtu_discovery {
        config.mtu_discovery_config(None);
    }
    Ok(())
}

/// The credit every QUIC connection of the instance grows its receive windows from, the size
/// `runtime.quic_window_budget` sets.
fn window_budget(budget: &QuicWindowBudget) -> Arc<WindowBudget> {
    budget.credit(|| {
        let credit = Arc::new(WindowBudget::new(0));
        let watched = Arc::downgrade(&credit);
        budget.watch(Box::new(move |bytes| {
            if let Some(credit) = watched.upgrade() {
                credit.set_limit(bytes);
            }
        }));
        credit
    })
}

/// A client's configuration from the TLS a protocol built and its transport parameters.
pub fn client_config(
    tls: rustls::ClientConfig,
    transport: Arc<TransportConfig>,
) -> Result<quinn::ClientConfig, String> {
    shared_client_config(Arc::new(tls), transport)
}

pub(crate) fn shared_client_config(
    tls: Arc<rustls::ClientConfig>,
    transport: Arc<TransportConfig>,
) -> Result<quinn::ClientConfig, String> {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|error| format!("QUIC needs TLS 1.3: {error}"))?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(transport);
    Ok(config)
}

/// A server's configuration from the TLS a protocol built and its transport parameters.
pub fn server_config(
    tls: rustls::ServerConfig,
    transport: Arc<TransportConfig>,
) -> Result<quinn::ServerConfig, String> {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls))
        .map_err(|error| format!("QUIC needs TLS 1.3: {error}"))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(transport);
    Ok(config)
}

/// The name quinn is to connect by; an address stands for itself.
pub fn server_name(name: &rustls::pki_types::ServerName<'_>) -> String {
    match name {
        rustls::pki_types::ServerName::DnsName(name) => name.as_ref().to_string(),
        rustls::pki_types::ServerName::IpAddress(address) => {
            std::net::IpAddr::from(*address).to_string()
        }
        _ => std::net::Ipv4Addr::UNSPECIFIED.to_string(),
    }
}

/// Hysteria's `server_ports` (`hysteria.ParsePorts`): each entry a port or `first:last`.
pub fn parse_ports(entries: &[String]) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for entry in entries {
        let bad = || format!("bad port range: {entry}");
        let (first, last) = match entry.split_once(':') {
            Some((first, last)) => (
                first.parse::<u16>().map_err(|_| bad())?,
                last.parse::<u16>().map_err(|_| bad())?,
            ),
            None => {
                let port = entry.parse::<u16>().map_err(|_| bad())?;
                (port, port)
            }
        };
        if first > last {
            return Err(bad());
        }
        ports.extend(first..=last);
    }
    Ok(ports)
}

/// `socket` with the server's port changing among `ports`, every `interval` to `interval_max`
/// (`hysteria.NewHopConn`), for as long as the socket lives.
pub fn hopping(
    socket: Arc<dyn AsyncUdpSocket>,
    remote: SocketAddr,
    ports: Vec<u16>,
    interval: Duration,
    interval_max: Duration,
) -> Result<Arc<dyn AsyncUdpSocket>, String> {
    const DEFAULT: Duration = Duration::from_secs(30);
    let (interval, interval_max) = match (interval.is_zero(), interval_max.is_zero()) {
        (true, true) => (DEFAULT, DEFAULT),
        (false, true) => (interval, interval),
        (true, false) => return Err("min and max hop interval must both be set".to_string()),
        (false, false) if interval > interval_max => {
            return Err("min hop interval must not be greater than max hop interval".to_string());
        }
        (false, false) => (interval, interval_max),
    };
    if interval < Duration::from_secs(5) {
        return Err("hop interval must be at least 5 seconds".to_string());
    }
    let hop = Hop::new(socket, remote, ports);
    let weak = Arc::downgrade(&hop);
    ours_api::task::spawn(async move {
        loop {
            let spread = (interval_max - interval).as_millis() as u64;
            let extra = if spread == 0 {
                0
            } else {
                rand_core::Rng::next_u64(&mut rand_core::UnwrapErr(getrandom::SysRng))
                    % (spread + 1)
            };
            tokio::time::sleep(interval + Duration::from_millis(extra)).await;
            let Some(hop) = weak.upgrade() else { return };
            hop.hop();
        }
    });
    Ok(hop)
}

/// A connection's bursts outrun the default receive buffer (~200 KiB) at a few Gbit/s, and BBR
/// does not slow down for what the socket drops. The kernel doubles the size asked for, and holds
/// memory only for what is queued.
const RECEIVE_BUFFER: usize = 4 << 20;
/// quic-go's `DefaultInitialMaxStreamData` and `DefaultInitialMaxData`.
const INITIAL_STREAM_WINDOW: u32 = 2 << 20;
const INITIAL_WINDOW: u32 = 3 << 20;
