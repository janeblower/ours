//! `auto_nft` of the running configuration: the capture set its rules ask for, written to the
//! kernel at start, after a reload and after a rule-set update, and removed at the end.

use ours_api::lock;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use ours_api::config::Config;
use ours_api::options::ReloadPolicy;
use ours_config::options::{DirectInboundOptions, ReloadOptions, RouteOptions};
use ours_kernel::Instance;
use ours_mod_router::bypass::{self, Mode};
use ours_mod_router::options::Rule;
use ours_mod_tproxy::options::{AutoNftOptions, TProxyInboundOptions};
use tracing::{debug, info};

/// What `auto_nft` asks of a configuration.
struct Wanted<'a> {
    inbound: &'a str,
    block: &'a AutoNftOptions,
    plan: ours_auto_nft::Plan,
}

fn listen_ports(options: &Config) -> (Option<u16>, Option<u16>) {
    // The loader puts the rules for `dns.listen` first: a sniff, then the hijack naming the
    // inbounds it adds.
    let Some(first) = options
        .sections
        .get::<Vec<Rule>>("route.rules")
        .and_then(|rules| rules.get(1))
    else {
        return (None, None);
    };
    if first.default_options.rule_action.action != "hijack-dns" {
        return (None, None);
    }
    let tags = &first.default_options.raw.inbound;
    let mut interfaces = None;
    let mut loopback = None;
    for (_, blocks) in options
        .inbounds
        .iter()
        .filter(|(name, _)| tags.contains(name))
    {
        let Some(direct) = blocks.get::<DirectInboundOptions>("direct") else {
            continue;
        };
        let host = direct
            .listen
            .listen
            .as_ref()
            .and_then(|address| address.0.to_std());
        let port = direct.listen.listen_port;
        let wildcard = host.is_none_or(|host| host.is_unspecified());
        if wildcard || host.is_some_and(|host| !host.is_loopback()) {
            interfaces.get_or_insert(port);
        }
        if wildcard || host.is_some_and(|host| host.is_loopback()) {
            loopback.get_or_insert(port);
        }
    }
    (interfaces, loopback)
}

fn range(prefix: &ours_codec::types::IpPrefix) -> Option<(IpAddr, IpAddr)> {
    let address = prefix.addr.to_std()?;
    Some(match address {
        IpAddr::V4(v4) => {
            let host = u32::MAX.checked_shr(u32::from(prefix.bits)).unwrap_or(0);
            (
                IpAddr::V4((u32::from(v4) & !host).into()),
                IpAddr::V4((u32::from(v4) | host).into()),
            )
        }
        IpAddr::V6(v6) => {
            let host = u128::MAX.checked_shr(u32::from(prefix.bits)).unwrap_or(0);
            (
                IpAddr::V6((u128::from(v6) & !host).into()),
                IpAddr::V6((u128::from(v6) | host).into()),
            )
        }
    })
}

fn wanted(options: &Config) -> Result<Option<Wanted<'_>>, String> {
    let found = options.inbounds.iter().find_map(|(name, blocks)| {
        let tproxy = blocks.get::<TProxyInboundOptions>("tproxy")?;
        tproxy
            .auto_nft
            .as_ref()
            .map(|block| (name.as_str(), tproxy, block))
    });
    let Some((inbound, tproxy, block)) = found else {
        return Ok(None);
    };
    if tproxy.listen.listen_port == 0 {
        return Err(format!("inbound {inbound}: auto_nft needs the listen port"));
    }
    let (dns_port, router_dns_port) = if block.dns {
        listen_ports(options)
    } else {
        (None, None)
    };
    if block.dns && dns_port.is_none() {
        return Err(format!("inbound {inbound}: auto_nft.dns needs dns.listen"));
    }
    let plan = ours_auto_nft::Plan {
        interfaces: block.interfaces.iter().cloned().collect(),
        port: tproxy.listen.listen_port,
        router: block.router,
        dns_port,
        router_dns_port,
        exclude: block
            .exclude
            .iter()
            .filter_map(|prefix| range(&prefix.0))
            .collect(),
        mark: block.mark,
        mask: block.mark_mask,
        route_table: block.route_table,
    };
    Ok(Some(Wanted {
        inbound,
        block,
        plan,
    }))
}

/// The plan of the configuration's `auto_nft`, if it has one: the defaults otherwise, which
/// `auto-nft clean` removes.
pub fn plan_or_default(options: Option<&Config>) -> Result<ours_auto_nft::Plan, String> {
    if let Some(wanted) = options.map(wanted).transpose()?.flatten() {
        return Ok(wanted.plan);
    }
    Ok(ours_auto_nft::Plan {
        interfaces: Vec::new(),
        port: 0,
        router: false,
        dns_port: None,
        router_dns_port: None,
        exclude: Vec::new(),
        mark: 0x100_0000,
        mask: 0x300_0000,
        route_table: 100,
    })
}

/// What `prepare` would refuse in `options`, for `check`.
pub fn check(options: &Config) -> Result<(), String> {
    wanted(options).map(drop)
}

/// Marks the sockets of `instance` before it opens one, so the table's output chain lets them
/// by.
pub fn prepare(options: &Config, instance: &Instance) -> Result<(), String> {
    let own = wanted(options)?.map_or_else(
        || crate::tun_own_mark(options),
        |wanted| wanted.plan.own_mark(),
    );
    instance.own_mark().set(own);
    Ok(())
}

fn keeps_connections(options: &Config) -> bool {
    options
        .sections
        .get::<ReloadOptions>("reload")
        .is_some_and(|reload| reload.connections == ReloadPolicy::Keep)
}

/// The table of the running instance, and the configuration it follows.
#[derive(Default)]
pub struct AutoNft {
    nft: ours_auto_nft::AutoNft,
    options: Mutex<Option<Config>>,
}

impl AutoNft {
    pub fn new() -> AutoNft {
        AutoNft::default()
    }

    /// Brings the table in line with `options`, which `instance` now runs.
    pub fn sync(&self, options: &Config, instance: &Instance) -> Result<(), String> {
        *lock(&self.options) = Some(options.clone());
        let Some(wanted) = wanted(options)? else {
            instance.dns().set_real_answers(None);
            if self.nft.is_applied() {
                self.nft.remove()?;
                info!("auto_nft: table removed");
            }
            instance.own_mark().set(crate::tun_own_mark(options));
            return Ok(());
        };
        instance.own_mark().set(wanted.plan.own_mark());
        let mode = if wanted.block.capture == "all" {
            Mode::All
        } else {
            Mode::Rules
        };
        let world = bypass::World::of(
            options.sections.get::<RouteOptions>("route"),
            instance.outbounds(),
            instance.default_outbound().as_ref(),
            instance.service::<ours_api::dns::FakeRanges>().as_deref(),
        );
        let capture = bypass::capture(&world, instance.rules().as_ref(), mode, wanted.inbound);
        for note in &capture.notes {
            debug!("auto_nft: {note}");
        }
        let elements: Vec<ours_auto_nft::Element> = capture
            .elements
            .iter()
            .map(|range| ours_auto_nft::Element {
                source: range.source,
                destination: range.destination,
                protocol: range.protocol,
                ports: range.ports,
            })
            .collect();
        let ipv4 = elements
            .iter()
            .filter(|element| element.destination.0.is_ipv4())
            .count();
        let ipv6 = elements.len() - ipv4;
        let change = self
            .nft
            .apply(&wanted.plan, elements, !keeps_connections(options))?;
        let answers = if wanted.block.fakeip_for_direct {
            None
        } else {
            bypass::Answers::new(
                &world,
                Arc::clone(instance.rules()),
                wanted.inbound,
                &capture,
            )
            .map(|answers| Arc::new(answers) as Arc<dyn ours_api::dns::RealAnswers>)
        };
        instance.dns().set_real_answers(answers);
        let how = if change.rebuilt {
            "table written"
        } else if change.updated {
            "sets updated"
        } else {
            "unchanged"
        };
        info!(
            "auto_nft: {how}: {ipv4} IPv4 and {ipv6} IPv6 elements, {} flows forgotten",
            change.forgotten
        );
        if let Some(error) = change.not_forgotten {
            tracing::warn!(
                "auto_nft: {error}; flows opened before stay past the proxy until they end"
            );
        }
        Ok(())
    }

    /// Follows a rule-set update with the configuration last synced.
    pub fn resync(&self, instance: &Instance) -> Result<(), String> {
        let options = lock(&self.options).clone();
        match options {
            Some(options) => self.sync(&options, instance),
            None => Ok(()),
        }
    }

    pub fn close(&self) -> Result<(), String> {
        self.nft.remove()
    }
}

/// `ours auto-nft clean`: removes what a process that died left, by the configuration's
/// plan when it can be read.
pub fn clean(options: Option<&Config>) -> Result<(), String> {
    ours_auto_nft::clean(&plan_or_default(options)?)
}

/// At the start of `run`: as `clean`, only when the table a process that died wrote is there.
pub fn clean_left(options: &Config) -> Result<bool, String> {
    ours_auto_nft::clean_left(&plan_or_default(Some(options))?)
}
