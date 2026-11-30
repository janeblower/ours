//! The values of the contract, built from option structs.

use std::time::Duration;

use ours_api::host::HostOptions;
use ours_api::{NetworkOptions, Resolver};

use super::{AbstractDialerOptions, DomainResolveOptions, RouteOptions};

fn nanos(value: &ours_codec::types::Duration) -> Option<Duration> {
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
        timeout: nanos(&options.timeout),
        client_subnet: options
            .client_subnet
            .as_ref()
            .and_then(|prefix| Some((prefix.0.addr.to_std()?, prefix.0.bits))),
    }
}

/// `NetworkOptions` of a dialer, where an empty list and no strategy means "as usual".
pub fn network_options(dialer: &AbstractDialerOptions) -> NetworkOptions {
    NetworkOptions {
        strategy: dialer.network_strategy,
        network_type: dialer.network_type.to_vec(),
        fallback_network_type: dialer.fallback_network_type.to_vec(),
        fallback_delay: nanos(&dialer.fallback_delay),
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
        default_interface: (!route.default_interface.is_empty())
            .then(|| route.default_interface.clone()),
        network: NetworkOptions {
            strategy: route.default_network_strategy,
            network_type: route.default_network_type.to_vec(),
            fallback_network_type: route.default_fallback_network_type.to_vec(),
            fallback_delay: nanos(&route.default_fallback_delay),
        },
        tcp_congestion: (!route.default_tcp_congestion.is_empty())
            .then(|| route.default_tcp_congestion.clone()),
    }
}
