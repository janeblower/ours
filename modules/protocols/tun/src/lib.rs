//! The `tun` inbound: a TUN device whose TCP, UDP and ICMP echo the process takes, with
//! sing-box's `auto_route`, `strict_route`, the include and exclude fields, and `auto_redirect`.

mod config;
mod nat;
pub mod options;
mod packet;
pub mod redirect;
pub mod route;
pub mod settings;
mod stack;

use ours_atomic64::AtomicU64;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use ours_api::shard::Handover;
use ours_api::{BoxFuture, Dispatch, Inbound, ShardInfo};
use ours_net_sys::SocketOptions;
use ours_relay::udpnat::UdpNat;
use ours_tun_sys::{IFF_MULTI_QUEUE, IFF_NO_PI, IFF_TUN};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use options::TunInboundOptions;
use settings::DnsMode;
pub use settings::Settings;
use stack::{Family, Queue, Stack, TYPE};

/// Multi-queue: every shard reads a queue of its own, and a reload's successor opens the device
/// while the inbound it replaces still holds it.
const FLAGS: i16 = IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE;
/// How often `auto_redirect` looks at the host's addresses and interfaces again.
const WATCH_EVERY: Duration = Duration::from_secs(5);

/// What only one inbound can hold: the rules at a first priority, and the nftables table.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Rules(u32),
    Table,
}

/// The inbound that holds each slot: a reload's successor takes it over, and the inbound it
/// replaced then leaves what is in it in place, though its own rules may look the same.
///
/// One for the process, not one per instance: a slot is the host's (the table has a fixed name,
/// the rules a priority), so an inbound of another instance in the process that takes it over
/// must keep the first one's close from deleting what it now holds.
fn owners() -> MutexGuard<'static, Vec<(Slot, u64)>> {
    static OWNERS: Mutex<Vec<(Slot, u64)>> = Mutex::new(Vec::new());
    OWNERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn claim(slot: Slot, id: u64) {
    let mut owners = owners();
    owners.retain(|(held, _)| *held != slot);
    owners.push((slot, id));
}

/// Whether `id` still held the slot, which it no longer does.
fn give_up(slot: Slot, id: u64) -> bool {
    let mut owners = owners();
    let held = owners.contains(&(slot, id));
    if held {
        owners.retain(|(other, _)| *other != slot);
    }
    held
}

/// Deletes what the tun inbounds of a process that died left in the kernel; the device and its
/// routes went with the process. Without `everything`, only `auto_redirect`'s table and, when the
/// table was there, its rule and routes. With it, those in any case, if `options` has
/// `auto_redirect` or cannot be read, and every rule at [`priorities`].
pub fn clean(options: Option<&ours_api::config::Config>, everything: bool) -> io::Result<()> {
    let redirects = options.is_none_or(|options| tuns(options).any(|tun| tun.auto_redirect));
    redirect::clean(!(everything && redirects))?;
    if !everything {
        return Ok(());
    }
    route::clear_priorities(&priorities(options))
}

fn tuns(options: &ours_api::config::Config) -> impl Iterator<Item = &TunInboundOptions> {
    options
        .inbounds
        .iter()
        .filter_map(|(_, blocks)| blocks.get::<TunInboundOptions>("tun"))
}

/// The `auto_route` priorities of each tun inbound of `options` with it, or the default ones
/// when there is no configuration to read. A configuration without such an inbound owns none:
/// sing-tun's rules and the host's sit at the same priorities.
fn priorities(options: Option<&ours_api::config::Config>) -> Vec<u32> {
    let Some(options) = options else {
        return route::owned_by(
            settings::DEFAULT_RULE_INDEX,
            Some(settings::DEFAULT_FALLBACK_RULE_INDEX),
        );
    };
    let or = |value: u32, default: u32| if value == 0 { default } else { value };
    let mut priorities = Vec::new();
    for tun in tuns(options).filter(|tun| tun.auto_route) {
        let fallback = tun.auto_redirect.then(|| {
            or(
                tun.auto_redirect_iproute2_fallback_rule_index,
                settings::DEFAULT_FALLBACK_RULE_INDEX,
            )
        });
        priorities.extend(route::owned_by(
            or(tun.iproute2_rule_index, settings::DEFAULT_RULE_INDEX),
            fallback,
        ));
    }
    priorities
}

/// The output mark every socket of the process carries for `auto_redirect` of `options`, if a
/// tun inbound has it.
pub fn own_mark(options: &ours_api::config::Config) -> u32 {
    tuns(options)
        .find(|tun| tun.auto_redirect)
        .map_or(0, |tun| {
            if tun.auto_redirect_output_mark.0 == 0 {
                settings::DEFAULT_OUTPUT_MARK
            } else {
                tun.auto_redirect_output_mark.0
            }
        })
}

pub struct Tun {
    id: u64,
    tag: Arc<str>,
    settings: Settings,
    /// What its own listening sockets are opened with.
    socket: SocketOptions,
    running: Mutex<Running>,
}

#[derive(Default)]
struct Running {
    name: String,
    index: u32,
    stack: Option<Arc<Stack>>,
    first_queue: Option<OwnedFd>,
    owner: bool,
    routing: Option<route::Applied>,
    redirect: Option<Redirect>,
    tasks: Vec<JoinHandle<()>>,
}

struct Redirect {
    routes: Arc<Mutex<redirect::Routes>>,
    openwrt: bool,
}

/// `tun` and the number after the highest of the `tunN` there are (sing-tun's
/// `CalculateInterfaceName`).
fn next_name() -> io::Result<String> {
    let links = ours_net_info::netlink::links()?;
    let next = links
        .iter()
        .filter_map(|link| link.name.strip_prefix("tun")?.parse::<i16>().ok())
        .filter(|index| *index >= 0)
        .map(|index| index + 1)
        .max();
    Ok(format!("tun{}", next.unwrap_or(0)))
}

fn broadcast(address: IpAddr, prefix: u8) -> Option<IpAddr> {
    let IpAddr::V4(v4) = address else { return None };
    let host = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
    Some(IpAddr::V4((u32::from(v4) | host).into()))
}

pub fn build(
    tag: &str,
    options: &TunInboundOptions,
    cx: &ours_api::Context<'_>,
) -> Result<Arc<dyn Inbound>, String> {
    let settings = Settings::new(options)?;
    if settings.auto_redirect && cx.default_mark != 0 {
        return Err("auto_redirect: conflicts with route.default_mark".to_string());
    }
    static NEXT: AtomicU64 = AtomicU64::new(1);
    Ok(Arc::new(Tun {
        id: NEXT.fetch_add(1, Ordering::Relaxed),
        tag: tag.into(),
        settings,
        socket: SocketOptions {
            own_mark: ours_config::options::own_mark(cx.services),
            ..SocketOptions::default()
        },
        running: Mutex::default(),
    }))
}

impl Tun {
    fn running(&self) -> MutexGuard<'_, Running> {
        self.running
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn label(&self) -> String {
        format!("inbound/{TYPE}[{}]", self.tag)
    }

    fn stack(&self) -> Arc<Stack> {
        let settings = &self.settings;
        let family = |v6: bool| {
            let (address, prefix) = *settings.prefixes(v6).first()?;
            Some(Family {
                address,
                next: settings.next(v6)?,
                tcp_port: AtomicU16::new(0),
                broadcast: broadcast(address, prefix),
                loopback: settings
                    .loopback
                    .iter()
                    .copied()
                    .filter(|loopback| loopback.is_ipv6() == v6)
                    .collect(),
            })
        };
        Arc::new(Stack {
            tag: Arc::clone(&self.tag),
            families: [family(false), family(true)],
            tcp: nat::TcpNat::default(),
            udp: UdpNat::new(settings.nat),
            udp_timeout: settings.udp_timeout,
            dns: settings.hijacked_dns(),
            exhausted: Default::default(),
        })
    }

    /// Creates and configures the device with its first queue.
    fn create(&self, running: &mut Running) -> io::Result<OwnedFd> {
        let settings = &self.settings;
        let wanted = if settings.name.is_empty() {
            next_name()?
        } else {
            settings.name.clone()
        };
        let (queue, name) = ours_tun_sys::open(&wanted, FLAGS).map_err(|error| {
            ours_net_sys::needs(
                error,
                format_args!("create TUN device {wanted}"),
                "requires CAP_NET_ADMIN",
            )
        })?;
        let index = ours_net_info::link::index(&name)?;
        for v6 in [false, true] {
            for (address, prefix) in settings.prefixes(v6) {
                ours_net_info::link::add_address(index, address, prefix)?;
            }
        }
        ours_net_info::link::set_up(index, Some(settings.mtu))?;
        let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"), "2");
        running.name = name;
        running.index = index;
        Ok(queue)
    }

    /// The first start: the device, the stack's listeners, the routing and `auto_redirect`.
    fn open(&self, running: &mut Running, dispatcher: &Arc<dyn Dispatch>) -> io::Result<()> {
        let queue = self.create(running)?;
        running.first_queue = Some(queue);
        let stack = self.stack();
        running.stack = Some(Arc::clone(&stack));
        let mut tasks = Vec::new();
        for v6 in [false, true] {
            let Some(family) = &stack.families[usize::from(v6)] else {
                continue;
            };
            let (listener, _) = ours_net_sys::tcp_listener_handed(
                SocketAddr::new(family.address, 0),
                &self.socket,
            )?;
            family
                .tcp_port
                .store(listener.local_addr()?.port(), Ordering::Relaxed);
            tasks.push(ours_api::task::spawn(stack::accept(
                Arc::clone(&stack),
                listener,
                Arc::clone(dispatcher),
            )));
        }
        tasks.push(ours_api::task::spawn(Arc::clone(&stack).expire()));
        running.tasks.extend(tasks);
        claim(Slot::Rules(self.settings.rule_index), self.id);
        running.owner = true;
        let settings = &self.settings;
        if settings.dns_mode == DnsMode::Native {
            warn!(
                "{}: dns_mode native: systemd-resolved is not configured",
                self.label()
            );
        }
        let routing = route::apply(settings, &running.name, running.index)
            .map_err(|error| io::Error::new(error.kind(), format!("set routes: {error}")))?;
        let table = routing.table();
        running.routing = Some(routing);
        if settings.auto_redirect {
            self.start_redirect(running, &stack, dispatcher, table)
                .map_err(|error| io::Error::new(error.kind(), format!("auto_redirect: {error}")))?;
        }
        info!("{}: started at {}", self.label(), running.name);
        Ok(())
    }

    fn start_redirect(
        &self,
        running: &mut Running,
        stack: &Arc<Stack>,
        dispatcher: &Arc<dyn Dispatch>,
        table: u32,
    ) -> io::Result<()> {
        let settings = &self.settings;
        let v6 = !settings.inet6.is_empty();
        let (listener, _) =
            ours_net_sys::tcp_listener_handed(redirect::listen_address(v6), &self.socket)?;
        claim(Slot::Table, self.id);
        let port = listener.local_addr()?.port();
        running
            .tasks
            .push(ours_api::task::spawn(stack::accept_redirected(
                Arc::clone(stack),
                listener,
                Arc::clone(dispatcher),
            )));
        let plan = redirect::Plan::new(settings, &running.name, port, redirect::local_prefixes()?);
        redirect::write(&redirect::table(&plan))?;
        let routes = redirect::Routes::apply(
            redirect::free_table(table)?,
            &running.name,
            !settings.inet4.is_empty(),
            v6,
        );
        let routes = match routes {
            Ok(routes) => Arc::new(Mutex::new(routes)),
            Err(error) => {
                let _ = redirect::delete_table();
                return Err(error);
            }
        };
        let openwrt = match redirect::openwrt(&running.name, false) {
            Ok(written) => written,
            Err(error) => {
                warn!("{}: configure the OpenWrt firewall: {error}", self.label());
                false
            }
        };
        running.tasks.push(ours_api::task::spawn(watch(
            self.label(),
            plan,
            Arc::clone(&routes),
            !settings.inet4.is_empty(),
            v6,
        )));
        running.redirect = Some(Redirect { routes, openwrt });
        Ok(())
    }

    /// Undoes what the first start did, but what a successor took over.
    fn release(&self, running: &mut Running) {
        if !running.owner {
            return;
        }
        running.owner = false;
        if let Some(redirect) = running.redirect.take() {
            redirect
                .routes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove();
            if give_up(Slot::Table, self.id) {
                let _ = redirect::delete_table();
                if redirect.openwrt
                    && let Err(error) = redirect::openwrt(&running.name, true)
                {
                    warn!("{}: clean the OpenWrt firewall: {error}", self.label());
                }
            }
        }
        if !give_up(Slot::Rules(self.settings.rule_index), self.id) {
            return;
        }
        if let Some(routing) = running.routing.take() {
            route::remove(&routing);
        }
        for v6 in [false, true] {
            for (address, prefix) in self.settings.prefixes(v6) {
                let _ = ours_net_info::link::delete_address(running.index, address, prefix);
            }
        }
    }
}

/// Keeps `auto_redirect`'s local address sets and local routes in line with the host.
async fn watch(
    label: String,
    mut plan: redirect::Plan,
    routes: Arc<Mutex<redirect::Routes>>,
    v4: bool,
    v6: bool,
) {
    let mut every = tokio::time::interval(WATCH_EVERY);
    every.tick().await;
    loop {
        every.tick().await;
        match redirect::local_prefixes() {
            Ok(local) if local != plan.local => {
                plan.local = local;
                if let Err(error) = redirect::write(&redirect::update_local(&plan)) {
                    warn!("{label}: update the local address sets: {error}");
                }
            }
            Ok(_) => {}
            Err(error) => warn!("{label}: read the host's addresses: {error}"),
        }
        let name = plan.name.clone();
        let result = routes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .reconcile(&name, v4, v6);
        if let Err(error) = result {
            warn!("{label}: update the redirect routes: {error}");
        }
    }
}

impl Inbound for Tun {
    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        _shard: &ShardInfo,
        _sockets: &Handover,
    ) -> io::Result<()> {
        let mut running = self.running();
        let queue = match running.first_queue.take() {
            Some(queue) => queue,
            None if running.stack.is_none() => {
                if let Err(error) = self.open(&mut running, &dispatcher) {
                    running.tasks.drain(..).for_each(|task| task.abort());
                    self.release(&mut running);
                    *running = Running::default();
                    return Err(error);
                }
                running.first_queue.take().expect("opened above")
            }
            None => ours_tun_sys::open(&running.name, FLAGS)?.0,
        };
        let stack = Arc::clone(running.stack.as_ref().expect("opened above"));
        let queue = Queue::new(queue)?;
        running.tasks.push(ours_api::task::spawn(stack::run(
            stack,
            queue,
            self.settings.mtu as usize,
            dispatcher,
        )));
        Ok(())
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        let mut running = self.running();
        let tasks = std::mem::take(&mut running.tasks);
        tasks.iter().for_each(JoinHandle::abort);
        self.release(&mut running);
        *running = Running::default();
        drop(running);
        Box::pin(async move {
            for task in tasks {
                let _ = task.await;
            }
        })
    }
}

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "tun",
    requires: &[],
    provides: &[
        ours_api::Provide::Inbound {
            key: "tun",
            decode: config::decode,
            build: |tag, blocks, cx| build(tag, blocks.protocol()?, cx),
        },
        ours_api::Provide::Check(config::check),
        ours_api::Provide::Schema {
            name: "inbounds.tun",
            schema: config::schema,
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::config::{Blocks, Config, Decoded};

    fn with_tun(tun: TunInboundOptions) -> Config {
        Config {
            inbounds: vec![("t".into(), Blocks::of("tun", Decoded::new(tun)))],
            ..Config::default()
        }
    }

    #[test]
    fn rules_are_cleaned_at_the_priorities_a_tun_owns() {
        let defaults = route::owned_by(
            settings::DEFAULT_RULE_INDEX,
            Some(settings::DEFAULT_FALLBACK_RULE_INDEX),
        );
        assert_eq!(priorities(None), defaults, "unreadable configuration");
        assert_eq!(priorities(Some(&Config::default())), [0u32; 0], "no tun");
        let plain = TunInboundOptions::default();
        assert_eq!(priorities(Some(&with_tun(plain.clone()))), [0u32; 0]);
        let routed = TunInboundOptions {
            auto_route: true,
            iproute2_rule_index: 100,
            ..plain
        };
        assert_eq!(
            priorities(Some(&with_tun(routed))),
            route::owned_by(100, None)
        );
    }

    #[test]
    fn a_slot_taken_over_is_left_to_its_new_owner() {
        let (first, second) = (u64::MAX - 1, u64::MAX);
        claim(Slot::Rules(u32::MAX), first);
        claim(Slot::Rules(u32::MAX), second);
        assert!(
            !give_up(Slot::Rules(u32::MAX), first),
            "the first owner's close would delete what the second holds"
        );
        assert!(give_up(Slot::Rules(u32::MAX), second));
        assert!(!give_up(Slot::Rules(u32::MAX), second));
    }
}
