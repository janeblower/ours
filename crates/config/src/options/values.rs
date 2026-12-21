//! The values of the contract, built from option structs.

use std::time::Duration;

use ours_api::host::HostOptions;
use ours_api::{NetworkOptions, Resolver};

use super::{AbstractDialerOptions, DomainResolveOptions, RouteOptions};

fn nanos(value: ours_codec::types::Duration) -> Option<Duration> {
    u64::try_from(value.as_nanos())
        .ok()
        .filter(|&nanos| nanos > 0)
        .map(Duration::from_nanos)
}

/// The resolver a `domain_resolver` or `resolve` action names.
pub fn resolver(options: &DomainResolveOptions) -> Resolver {
    Resolver {
        server: options.server.clone(),
        strategy: options.strategy,
        disable_cache: options.disable_cache,
        disable_optimistic_cache: options.disable_optimistic_cache,
        rewrite_ttl: options.rewrite_ttl,
        timeout: nanos(options.timeout),
        client_subnet: options
            .client_subnet
            .as_ref()
            .and_then(|prefix| Some((prefix.0.addr.to_std()?, prefix.0.bits))),
    }
}

/// `NetworkOptions` of a dialer, where an empty list and no strategy means "as usual".
pub fn network_options(dialer: &AbstractDialerOptions) -> NetworkOptions {
    NetworkOptions {
        strategy: dialer.interfaces.strategy,
        network_type: dialer.interfaces.types.to_vec(),
        fallback_network_type: dialer.interfaces.fallback.to_vec(),
        fallback_delay: nanos(dialer.fallback_delay),
    }
}

/// What routing needs from the host, as `route` asks for it.
pub fn host_options(route: Option<&RouteOptions>) -> HostOptions {
    let Some(route) = route else {
        return HostOptions::default();
    };
    HostOptions {
        find_process: route.find_process,
        find_neighbor: route.find_neighbor,
        lease_files: route.dhcp_lease_files.to_vec(),
        auto_detect_interface: route.auto_detect_interface,
        default_interface: (!route.dial.interface.is_empty()).then(|| route.dial.interface.clone()),
        network: NetworkOptions {
            strategy: route.dial.interfaces.strategy,
            network_type: route.dial.interfaces.types.to_vec(),
            fallback_network_type: route.dial.interfaces.fallback.to_vec(),
            fallback_delay: nanos(route.dial.fallback_delay),
        },
        tcp_congestion: (!route.dial.tcp.congestion.is_empty())
            .then(|| route.dial.tcp.congestion.clone()),
    }
}
