//! The `ntp` option: an SNTP client keeping the clock's offset, and the system clock where
//! sing-box writes it.
//!
//! The component is built and started with the instance, like any other, and logs every failure
//! instead of failing the configuration: a time server being unreachable must not keep a proxy
//! from running.

use ours_api::lock;
use ours_ntp_wire as message;
mod options;
mod service;

pub use options::NTPOptions;

pub use message::{ClockError, ClockOffset, Leap, Message, Response};
pub use service::{
    Clock, DEFAULT_INTERVAL, DEFAULT_PORT, DEFAULT_SERVER, DEFAULT_TIMEOUT, Options, Service,
    TIME_LAYOUT, exchange, set_system_time,
};

use std::sync::{Arc, Mutex};

use ours_api::adapter::Context;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::plan::Plan;

/// The service an instance runs when the configuration enables `ntp`.
pub struct Ntp {
    options: Arc<Options>,
    /// The instance's time, which the service moves.
    clock: message::clock::Clock,
    service: Mutex<Option<Service>>,
}

impl Ntp {
    /// The component of an `ntp` section that is enabled; `None` otherwise.
    pub fn build(options: &NTPOptions, cx: &Context<'_>) -> Result<Option<Arc<Ntp>>, String> {
        if !options.enabled {
            return Ok(None);
        }
        let options = Arc::new(Options::from_options(options, cx)?);
        Ok(Some(Arc::new(Ntp {
            options,
            clock: ours_config::options::clock(cx.services),
            service: Mutex::new(None),
        })))
    }

    /// The component a reload keeps, when the plan left the `ntp` component alone.
    pub fn reusable(plan: &Plan, previous: Option<&Arc<Ntp>>) -> Option<Arc<Ntp>> {
        let changed = plan
            .change(&ComponentId::singleton(ComponentKind::Ntp))
            .is_some();
        previous.filter(|_| !changed).map(Arc::clone)
    }

    /// Points its dialer at the outbounds of the configuration that runs, so `detour` resolves
    /// and moves with a reload as every other dialer does.
    pub fn set_dial_table(&self, table: &Arc<ours_api::DialTable>) {
        if let Some(dialer) = &self.options.dialer {
            dialer.set_table(table);
        }
    }

    /// Starts the first exchange and the ones after it on the current shard's runtime; a start
    /// of an already running component changes nothing.
    pub fn start(&self) {
        let mut service = lock(&self.service);
        if service.is_none() {
            *service = Some(Service::start(
                Arc::clone(&self.options),
                Clock::of(self.clock.clone()),
            ));
        }
    }

    /// Stops the exchanges; the clock keeps its offset.
    pub fn close(&self) {
        *lock(&self.service) = None;
    }

    pub fn options(&self) -> &Arc<Options> {
        &self.options
    }

    /// The clock the service keeps, once started.
    pub fn clock(&self) -> Option<Arc<Clock>> {
        lock(&self.service)
            .as_ref()
            .map(|service| Arc::clone(service.clock()))
    }

    pub fn is_running(&self) -> bool {
        lock(&self.service).is_some()
    }
}

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "ntp",
    requires: &["dial"],
    provides: &[
        ours_api::Provide::Section {
            key: "ntp",
            kind: Some(ours_api::ComponentKind::Ntp),
            decode: section,
        },
        ours_api::Provide::Schema {
            name: "ntp",
            schema: options::schema,
        },
        ours_api::Provide::Unit(|| Box::new(Unit::default())),
    ],
};

/// The `ntp` section as the native configuration writes it: on by its presence, the server as
/// `host:port`, the dialer in a `dial` block.
fn section(
    node: &ours_json::Node,
    scope: &dyn ours_api::config::Scope,
) -> ours_codec::Result<ours_api::config::Decoded> {
    use ours_config as config;
    let mut fields = config::members(node, "ntp")?;
    if let Some(member) = fields.iter().find(|member| member.key == "enabled") {
        return Err(config::error(
            member.key_span,
            "ntp: no `enabled` here: the block's presence turns it on",
        ));
    }
    config::split_address(&mut fields, "server", "server_port", true)?;
    let mut members = vec![ours_json::Member::new(
        "enabled",
        ours_json::Value::Bool(true),
    )];
    if let Some(dial) = config::take(&mut fields, "dial") {
        let mut dial = config::members(&dial.value, "dial")?;
        if let Some(detour) = dial.iter().find(|field| field.key == "detour") {
            scope.any(&detour.value, "detour")?;
        }
        config::rename(
            &mut dial,
            &[("interface", "bind_interface"), ("fwmark", "routing_mark")],
        )?;
        fields.extend(dial);
    }
    members.extend(fields);
    ours_api::config::Decoded::of::<NTPOptions>(&ours_json::Node {
        value: ours_json::Value::Object(members),
        span: node.span,
    })
}

type Running = Arc<Mutex<Option<Arc<Ntp>>>>;

/// The `ntp` component of whichever configuration runs.
#[derive(Default)]
struct Unit(Running);

struct Built {
    running: Running,
    ntp: Option<Arc<Ntp>>,
    clock: message::clock::Clock,
}

impl ours_api::Unit for Unit {
    fn build(&self, build: &mut ours_api::Build<'_>) -> Result<Box<dyn ours_api::Stage>, String> {
        let running = lock(&self.0).clone();
        let ntp = match Ntp::reusable(build.plan, running.as_ref()) {
            Some(running) => Some(running),
            None => match build.section::<NTPOptions>("ntp") {
                Some(options) => Ntp::build(options, &build.context())?,
                None => None,
            },
        };
        if let Some(ntp) = &ntp {
            ntp.set_dial_table(&build.services.require::<ours_api::DialTable>()?);
            build.services.insert(Arc::clone(ntp));
        }
        Ok(Box::new(Built {
            running: Arc::clone(&self.0),
            ntp,
            clock: ours_config::options::clock(build.services),
        }))
    }

    fn close(&self) {
        if let Some(ntp) = &*lock(&self.0) {
            ntp.close();
        }
    }
}

impl ours_api::Stage for Built {
    /// A start that fails leaves the clock as it was, and a replaced component keeps running
    /// until its successor does. Without `ntp` the instance's time is the system's again.
    fn commit(self: Box<Self>) {
        match &self.ntp {
            Some(ntp) => ntp.start(),
            None => self.clock.set_offset(ClockOffset::default()),
        }
        let previous = std::mem::replace(&mut *lock(&self.running), self.ntp.clone());
        if let Some(previous) = previous
            && !self
                .ntp
                .as_ref()
                .is_some_and(|ntp| Arc::ptr_eq(ntp, &previous))
        {
            previous.close();
        }
    }
}
