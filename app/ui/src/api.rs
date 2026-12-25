//! Admin API, version 1 under `/api/v1/`. Requests execute in the signal loop, so a change of
//! the configuration and a reload from a signal never interleave; what waits on the network
//! (a group's probe) answers from a task of its own.
use crate::history::History;
use crate::positions::Positions;
use crate::{Event, Host, Running};
use ours_api::Network;
use ours_api::config::Config;
use ours_api::dispatch::Why;
use ours_api::plan::Change;
use ours_json::{Member, Node, Value};
use ours_kernel::{Graph, Instance};
use ours_tracker::observe::Blame;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::oneshot;
pub struct Request {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) body: Vec<u8>,
    pub(crate) respond: oneshot::Sender<Reply>,
}
impl Request {
    /// Whether the client gave up waiting, so the request is better not executed at all.
    pub fn abandoned(&self) -> bool {
        self.respond.is_closed()
    }
}
pub(crate) struct Reply {
    pub status: u16,
    pub body: String,
    pub kind: &'static str,
}
impl Reply {
    pub(crate) fn json(value: Value) -> Self {
        Self {
            status: 200,
            body: ours_json::to_string_pretty(&value),
            kind: "application/json",
        }
    }
    pub(crate) fn error(status: u16, error: &str) -> Self {
        Self {
            status,
            ..Self::json(obj([("error", text(error))]))
        }
    }
}
/// Where the API is served; a change that breaks clients takes the next number.
pub(crate) const PREFIX: &str = "/api/v1/";
const VERSION: u64 = 1;

/// The status an error is answered with.
fn status(error: &str) -> u16 {
    if error.starts_with("conflict:") {
        409
    } else if error == UNKNOWN {
        404
    } else {
        400
    }
}
const UNKNOWN: &str = "unknown endpoint";

/// The clock of `instance`, which its `ntp` service sets.
fn clock(instance: &Instance) -> ours_clock::Clock {
    instance
        .service::<ours_clock::Clock>()
        .map(|clock| ours_clock::Clock::clone(&clock))
        .unwrap_or_default()
}

/// The host's time, which the times modules report (a tunnel's handshake, an adblock list's
/// download) are of; the page measures their age against it rather than the browser's clock.
#[expect(
    clippy::disallowed_methods,
    reason = "compared with times the modules take from the host"
)]
pub(crate) fn host_now() -> std::time::SystemTime {
    std::time::SystemTime::now()
}

/// Milliseconds since the Unix epoch, as the browser's `Date` takes them.
pub(crate) fn unix_ms(time: std::time::SystemTime) -> u64 {
    time.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}
/// A name a client sent, with what would hide or reorder it on the page escaped: control
/// characters and bidi overrides, which can show one destination as another.
pub(crate) fn visible(name: &str) -> String {
    name.chars()
        .map(|c| {
            let bidi = matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            match c.is_control() || bidi {
                true => c.escape_unicode().to_string(),
                false => c.to_string(),
            }
        })
        .collect()
}
pub(crate) fn text(s: impl ToString) -> Value {
    Value::String(s.to_string())
}
pub(crate) fn number(n: u64) -> Value {
    Value::Number(n.into())
}
pub(crate) fn array(values: impl IntoIterator<Item = Value>) -> Value {
    Value::Array(values.into_iter().map(Node::new).collect())
}
pub(crate) fn obj<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| Member::new(k, v)).collect())
}
pub(crate) fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Object(members) = v else {
        return None;
    };
    members
        .iter()
        .rev()
        .find(|m| m.key == key)
        .map(|m| &m.value.value)
}
fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    match get(v, key) {
        Some(Value::String(s)) => Ok(s),
        _ => Err(format!("missing string: {key}")),
    }
}
fn strings(values: impl IntoIterator<Item = impl ToString>) -> Value {
    array(values.into_iter().map(text))
}

pub struct State {
    revision: u64,
    /// Tells this run's revisions from another's, so a page left open across a restart, or a
    /// request it sends, is not taken as current.
    launch: u32,
    /// What ran before the last change, for a rollback to it.
    previous: Option<Running>,
    monitor: Arc<ours_tracker::observe::Monitor>,
    /// The one file `save` writes and what it held when last read or written.
    disk: Option<(std::path::PathBuf, Vec<u8>)>,
    positions: Positions,
    history: History,
}
impl State {
    /// `disk` is the file `save` may write back, when `running` came from exactly one file.
    pub fn new(
        running: &Running,
        disk: Option<std::path::PathBuf>,
        instance: &Instance,
    ) -> Result<Self, String> {
        let monitor = tracker(instance).enable_monitor();
        let mut positions = Positions::default();
        positions.switched(1, Some(running), &monitor);
        Ok(Self {
            revision: 1,
            launch: std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0) as u32,
            previous: None,
            disk: disk.map(|path| (path, running.source.as_bytes().to_vec())),
            positions,
            history: History::start(Arc::clone(&monitor), &running.options),
            monitor,
        })
    }
    /// Writes the traffic history down, as a run that ends must.
    pub fn save_history(&self) {
        self.history.save();
    }
    /// The next revision runs, from `running` unless its text is the last one's.
    fn switched(&mut self, running: Option<&Running>) {
        self.revision += 1;
        self.positions
            .switched(self.revision, running, &self.monitor);
        if let Some(running) = running {
            self.history.configure(&running.options);
        }
    }
    /// `running` was read again from its file, replacing `previous`.
    pub fn reloaded(&mut self, previous: Running, running: &Running) {
        self.previous = Some(previous);
        if let Some((_, bytes)) = &mut self.disk {
            *bytes = running.source.as_bytes().to_vec();
        }
        self.switched(Some(running));
    }
    /// The same text loads to other options now that its subscriptions changed: there is
    /// nothing to roll back to or save.
    pub fn refresh(&mut self) {
        self.switched(None);
    }
    /// Whether the file `save` writes holds what runs, so reading it again changes nothing.
    pub fn on_disk(&self, running: &Running) -> bool {
        self.disk.as_ref().is_some_and(|(path, expected)| {
            *expected == running.source.as_bytes()
                && std::fs::read(path).is_ok_and(|bytes| bytes == *expected)
        })
    }
    fn revision(&self) -> String {
        format!("{}-{:08x}", self.revision, self.launch)
    }
    /// Whether what runs is what the file holds; with no file to save to there is nothing to lose.
    fn saved(&self, running: &Running) -> bool {
        self.disk
            .as_ref()
            .is_none_or(|(_, expected)| *expected == running.source.as_bytes())
    }
    /// Executes `request` against the running instance and answers it; true when it switched
    /// `running` to another configuration.
    pub async fn serve(
        &mut self,
        request: Request,
        running: &mut Running,
        instance: &mut Instance,
        host: &dyn Host,
    ) -> bool {
        if request.abandoned() {
            return false;
        }
        let Some(route) = request.path.strip_prefix(PREFIX) else {
            let _ = request.respond.send(Reply::error(
                404,
                &format!("{UNKNOWN}: the Admin API is under {PREFIX}"),
            ));
            return false;
        };
        // A query string means nothing to the built-in endpoints; a module's may read one.
        let builtin = route.split_once('?').map_or(route, |(route, _)| route);
        if request.method == "POST" && builtin == "probe" {
            match self.prober(&request.body, instance) {
                Ok(outbound) => {
                    ours_api::task::spawn(async move {
                        let reply =
                            match tokio::time::timeout(std::time::Duration::from_secs(8), async {
                                let group =
                                    outbound.as_group().ok_or("outbound has no active probes")?;
                                group.probe_once().await
                            })
                            .await
                            {
                                Ok(Ok(_)) => Reply::json(obj([("checked", Value::Bool(true))])),
                                Ok(Err(error)) => Reply::error(400, &error),
                                Err(_) => Reply::error(
                                    400,
                                    "probe timed out; results will appear after completion",
                                ),
                            };
                        let _ = request.respond.send(reply);
                    });
                }
                Err(error) => {
                    let _ = request.respond.send(Reply::error(status(&error), &error));
                }
            }
            return false;
        }
        if request.method == "GET" && builtin == "metrics" {
            let body = ours_metrics::render(tracker(instance).len() as u64);
            let _ = request.respond.send(Reply {
                status: 200,
                body,
                kind: "text/plain; version=0.0.4; charset=utf-8",
            });
            return false;
        }
        let route = route.to_string();
        let revision = self.revision;
        let reply = match self
            .execute(&request, &route, running, instance, host)
            .await
        {
            Ok(value) => Reply::json(value),
            Err(error) => Reply::error(status(&error), &error),
        };
        let _ = request.respond.send(reply);
        self.revision != revision
    }
    /// The group a probe request names, once the request is known to be current.
    fn prober(
        &self,
        body: &[u8],
        instance: &Instance,
    ) -> Result<Arc<dyn ours_api::Outbound>, String> {
        let body = ours_json::parse(body).map_err(|e| e.to_string())?.value;
        if string(&body, "revision")? != self.revision() {
            return Err("conflict: running configuration changed; refresh before applying".into());
        }
        instance
            .dial_table()
            .get(string(&body, "group")?)
            .ok_or_else(|| "unknown group".to_string())
    }
    async fn execute(
        &mut self,
        request: &Request,
        route: &str,
        running: &mut Running,
        instance: &mut Instance,
        host: &dyn Host,
    ) -> Result<Value, String> {
        // Endpoints of modules, by name: `/api/v1/<module>/<path>`.
        if let Some((name, path)) = route.split_once('/')
            && let Some(endpoints) = instance
                .service::<ours_api::admin::Admin>()
                .and_then(|admin| admin.get(name).cloned())
        {
            if request.method == "GET" {
                return endpoints.get(path);
            }
            let body = ours_json::parse(&request.body)
                .map_err(|e| e.to_string())?
                .value;
            return endpoints.post(path, &body);
        }
        let route = route.split_once('?').map_or(route, |(route, _)| route);
        if request.method == "GET" {
            return match route {
                "status" => Ok(obj([
                    ("api", number(VERSION)),
                    ("version", text(host.version())),
                    ("revision", text(self.revision())),
                    ("now_ms", number(unix_ms(host_now()))),
                    (
                        "modules",
                        strings(
                            instance
                                .service::<ours_api::admin::Admin>()
                                .map(|admin| {
                                    admin
                                        .endpoints
                                        .iter()
                                        .map(|(name, _)| *name)
                                        .collect::<Vec<_>>()
                                })
                                .unwrap_or_default(),
                        ),
                    ),
                    ("can_rollback", Value::Bool(self.previous.is_some())),
                    ("can_save", Value::Bool(self.disk.is_some())),
                    ("saved", Value::Bool(self.saved(running))),
                    ("summary", self.summary(instance, host)),
                    ("groups", groups(&running.options, instance)),
                    ("outbounds", outbounds(&running.options, instance)),
                ])),
                "config" => Ok(obj([
                    ("revision", text(self.revision())),
                    ("source", text(&running.source)),
                    ("config", ours_native_config::runtime(&running.options)),
                    ("objects", objects(&running.source, host)),
                    ("graph", graph(&running.options)),
                ])),
                "connections" => Ok(obj([
                    ("connections", self.connections(&clock(instance))),
                    ("total_live", number(tracker(instance).len() as u64)),
                    (
                        "omitted",
                        number(
                            self.monitor
                                .omitted
                                .load(std::sync::atomic::Ordering::Relaxed),
                        ),
                    ),
                ])),
                "groups" => Ok(groups(&running.options, instance)),
                "outbounds" => Ok(outbounds(&running.options, instance)),
                "events" => Ok(array(host.events().iter().map(|event| self.event(event)))),
                "traffic" => {
                    let query = request.path.split_once('?').map_or("", |(_, query)| query);
                    self.history.answer(query)
                }
                "subscriptions" => Ok(host.subscriptions()),
                "clients" => Ok(host
                    .clients("list", &Value::Null, &running.options, &running.source)?
                    .value),
                _ => Err(UNKNOWN.into()),
            };
        }
        let body = ours_json::parse(&request.body)
            .map_err(|e| e.to_string())?
            .value;
        if let Ok(source) = string(&body, "source") {
            environment(source, &running.source)?;
        }
        if route == "subscriptions/update" {
            // Downloads run in the background; a change reloads the configuration as it runs.
            let name = string(&body, "name").ok().filter(|name| !name.is_empty());
            let started = host.update_subscriptions(name)?;
            return Ok(obj([("started", strings(started))]));
        }
        if let Some(action) = route.strip_prefix("clients/") {
            return self.clients(action, &body, running, instance, host).await;
        }
        if string(&body, "revision")? != self.revision() {
            return Err("conflict: running configuration changed; refresh before applying".into());
        }
        match route {
            "preview" => {
                let source = string(&body, "source")?;
                let options = host.load(source)?;
                // Full builder validation, without opening listeners or starting probes.
                let (plan, impact) = instance.preview_reload(&options, host.modules())?;
                Ok(obj([
                    ("graph", graph(&options)),
                    ("config", ours_native_config::runtime(&options)),
                    ("objects", objects(source, host)),
                    (
                        "changes",
                        array(plan.changes.iter().map(|(id, change)| {
                            let (code, causes) = match change {
                                Change::Added => ("added", Vec::new()),
                                Change::Removed => ("removed", Vec::new()),
                                Change::Updated => ("updated", Vec::new()),
                                Change::DependencyChanged(causes) => {
                                    ("dependency", causes.iter().collect())
                                }
                            };
                            obj([
                                ("id", text(id)),
                                ("change", text(code)),
                                ("causes", strings(causes)),
                            ])
                        })),
                    ),
                    ("kept", number(plan.unchanged.len() as u64)),
                    (
                        "impact",
                        obj([
                            ("closed", number(impact.closed as u64)),
                            ("kept", number(impact.kept as u64)),
                            ("moved", number(impact.moved as u64)),
                            (
                                "by",
                                obj(Why::ALL.map(|why| {
                                    (why.name(), number(impact.by[why as usize] as u64))
                                })),
                            ),
                            (
                                "examples",
                                array(impact.examples.iter().map(|example| {
                                    obj([
                                        ("id", text(example.id)),
                                        ("action", text(example.action)),
                                        ("why", text(example.why.map_or("", Why::name))),
                                        ("destination", text(visible(&example.destination))),
                                    ])
                                })),
                            ),
                        ]),
                    ),
                    (
                        "connection_policy",
                        text(
                            "Runtime reload policies decide keep/close/reroute; component diff is not a predicted connection count.",
                        ),
                    ),
                ]))
            }
            "apply" => {
                let source = string(&body, "source")?.to_string();
                let options = host.load(&source)?;
                self.apply(Running { options, source }, running, instance, host)
                    .await
            }
            "rollback" => {
                let previous = self.previous.clone().ok_or("no previous configuration")?;
                self.apply(previous, running, instance, host).await
            }
            "save" => {
                self.save(running)?;
                Ok(obj([("saved", Value::Bool(true))]))
            }
            "route" => {
                let mut flags = HashMap::new();
                for key in [
                    "inbound",
                    "destination",
                    "network",
                    "source",
                    "protocol",
                    "domain",
                    "client",
                ] {
                    if let Ok(value) = string(&body, key)
                        && !value.is_empty()
                    {
                        flags.insert(key.to_string(), value.to_string());
                    }
                }
                let metadata = host.explain(&running.options, &flags)?;
                let mut trace = vec![];
                let (decision, _, routed) = ours_route_api::walk::walk_limited(
                    instance.rules().as_ref(),
                    &metadata,
                    Some(&mut trace),
                    ours_tracker::observe::TRACE_LIMIT,
                );
                use ours_route_api::walk::Decision;
                let (code, outbound, method) = match decision {
                    Decision::Default => {
                        ("default", instance.default_outbound().tag().to_string(), "")
                    }
                    Decision::Outbound(tag) => ("outbound", tag, ""),
                    Decision::Reject(method) => ("reject", String::new(), method.name()),
                    Decision::HijackDns => ("hijack-dns", String::new(), ""),
                };
                Ok(obj([
                    ("decision", text(code)),
                    ("outbound", text(outbound)),
                    ("method", text(method)),
                    ("destination", text(routed.destination)),
                    (
                        "trace",
                        trace_json(&trace, |index| self.positions.of(self.revision, index)),
                    ),
                    (
                        "note",
                        text(
                            "Simulation on active rules. Sniff/DNS/process results must be supplied; no network requests are made.",
                        ),
                    ),
                ]))
            }
            "select" => {
                let tag = string(&body, "group")?;
                let member = string(&body, "member")?;
                instance
                    .dial_table()
                    .get(tag)
                    .ok_or("unknown group")?
                    .as_group()
                    .ok_or("outbound is not a selector")?
                    .select(member)?;
                tracing::info!("dashboard: selector {tag} -> {member}");
                Ok(obj([("selected", text(member))]))
            }
            "close" => {
                let id: usize = string(&body, "id")?
                    .parse()
                    .map_err(|_| "invalid connection id")?;
                let mut found = false;
                tracker(instance).for_each(|c| {
                    if c.metadata.id == id {
                        c.close();
                        self.monitor.update(id, |s| {
                            s.state = "closed".into();
                            s.reason = "dashboard".into();
                        });
                        found = true;
                    }
                });
                if !found {
                    return Err("connection already closed".into());
                }
                Ok(obj([("closed", Value::Bool(true))]))
            }
            "edit" => {
                // The object's own text is replaced; the rest of the YAML, comments included, stays.
                let source = string(&body, "source")?;
                let origin = origin(source, string(&body, "id")?, host)?;
                let edited =
                    ours_native_config::replace_object(source, &origin, string(&body, "text")?)
                        .map_err(|e| e.located(source.as_bytes()))?;
                environment(&edited, &running.source)?;
                host.load(&edited)?;
                Ok(obj([("source", text(edited))]))
            }
            "draft" => {
                // A value set or a list item added at a path of the draft; the rest of its text stays.
                let source = string(&body, "source")?;
                let path: Vec<ours_native_config::Segment> = string(&body, "path")?
                    .split('.')
                    .map(ours_native_config::Segment::key)
                    .collect();
                let value = string(&body, "value")?;
                let edited = match string(&body, "op")? {
                    "set" => draft_set(source, &path, value)?,
                    "append" => draft_append(source, &path, value)?,
                    other => return Err(format!("unknown draft operation: {other}")),
                };
                environment(&edited, &running.source)?;
                host.load(&edited)?;
                Ok(obj([("source", text(edited))]))
            }
            "move" => {
                let source = string(&body, "source")?;
                let moved = origin(source, string(&body, "id")?, host)?;
                let before = match string(&body, "before") {
                    Ok(id) if !id.is_empty() => Some(origin(source, id, host)?),
                    _ => None,
                };
                let edited = ours_native_config::move_object(source, &moved, before.as_ref())
                    .map_err(|e| e.located(source.as_bytes()))?;
                environment(&edited, &running.source)?;
                host.load(&edited)?;
                Ok(obj([("source", text(edited))]))
            }
            _ => Err(UNKNOWN.into()),
        }
    }
    /// A client action; what it changes is applied at once, and a changed YAML is saved when
    /// what runs was saved before it.
    async fn clients(
        &mut self,
        action: &str,
        body: &Value,
        running: &mut Running,
        instance: &mut Instance,
        host: &dyn Host,
    ) -> Result<Value, String> {
        let reply = host.clients(action, body, &running.options, &running.source)?;
        let mut warnings = reply.warnings;
        if reply.source.is_some() || reply.reload {
            let was_saved = self.saved(running);
            let source = reply
                .source
                .clone()
                .unwrap_or_else(|| running.source.clone());
            environment(&source, &running.source)?;
            let options = host.load(&source)?;
            self.apply(Running { options, source }, running, instance, host)
                .await?;
            if reply.source.is_some() {
                if !was_saved {
                    warnings.push("not saved: the running configuration has changes that are not saved; save it from the configuration page".into());
                } else if let Err(error) = self.save(running) {
                    warnings.push(format!(
                        "not saved: {error}; the change lasts until the process restarts"
                    ));
                }
            }
        }
        let Value::Object(mut members) = reply.value else {
            return Ok(reply.value);
        };
        members.push(Member::new("warnings", strings(warnings)));
        members.push(Member::new("revision", text(self.revision())));
        Ok(Value::Object(members))
    }
    async fn apply(
        &mut self,
        next: Running,
        running: &mut Running,
        instance: &mut Instance,
        host: &dyn Host,
    ) -> Result<Value, String> {
        let reloaded = host.apply(&next.options, instance).await?;
        self.previous = Some(std::mem::replace(running, next));
        self.switched(Some(running));
        tracing::info!(
            "dashboard: applied revision {} ({} closed, {} kept)",
            self.revision,
            reloaded.closed,
            reloaded.kept
        );
        Ok(obj([
            ("revision", text(self.revision())),
            ("closed", number(reloaded.closed as u64)),
            ("kept", number(reloaded.kept as u64)),
        ]))
    }
    fn save(&mut self, running: &Running) -> Result<(), String> {
        use std::fs;
        let (path, expected) = self.disk.as_mut().ok_or(
            "saving merged/stdin configurations is unavailable; download the configuration",
        )?;
        let meta = fs::symlink_metadata(&*path).map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err("save requires a regular configuration file, not a symlink".into());
        }
        if fs::read(&*path).map_err(|e| e.to_string())? != *expected {
            return Err("conflict: file changed on disk; refusing to overwrite".into());
        }
        ours_journal::journal::replace(path, running.source.as_bytes())
            .map_err(|e| e.to_string())?;
        *expected = running.source.as_bytes().to_vec();
        Ok(())
    }
    fn event(&self, event: &Event) -> Value {
        let yaml = event
            .message
            .split_once("rejected by rule[")
            .and_then(|(_, rest)| rest.split_once(']')?.0.parse().ok())
            .and_then(|index| self.positions.at(event.time, index));
        let mut event = vec![
            Member::new("id", number(event.id)),
            Member::new("time_ms", number(unix_ms(event.time))),
            Member::new("level", text(&event.level)),
            Member::new("message", text(visible(&event.message))),
        ];
        event.extend(yaml.map(|place| Member::new("yaml", place)));
        Value::Object(event)
    }
    fn connections(&self, clock: &ours_clock::Clock) -> Value {
        array(self.monitor.snapshot().iter().map(|s| {
            let m = &s.metadata;
            obj([
                ("id", text(m.id)),
                ("inbound", text(&m.inbound)),
                ("network", text(m.network.name())),
                ("source", text(m.source)),
                ("destination", text(visible(&m.destination.to_string()))),
                (
                    "original",
                    text(visible(&m.inbound_destination().to_string())),
                ),
                ("domain", text(visible(m.domain().unwrap_or("")))),
                ("protocol", text(m.protocol().unwrap_or(""))),
                ("resolved", strings(&m.learned().resolved)),
                ("fake", m.learned().fake.map_or(Value::Null, text)),
                ("reverse", m.learned().reverse.map_or(Value::Null, text)),
                ("chain", strings(&s.chain)),
                ("state", text(&s.state)),
                ("reason", text(&s.reason)),
                ("closed", Value::Bool(s.closed)),
                (
                    "started_ms",
                    number(unix_ms(clock.now() - s.started.elapsed())),
                ),
                ("elapsed_ms", number(s.elapsed_ms)),
                (
                    "up",
                    number(s.up.up.load(std::sync::atomic::Ordering::Relaxed)),
                ),
                (
                    "down",
                    number(s.up.down.load(std::sync::atomic::Ordering::Relaxed)),
                ),
                (
                    "trace",
                    trace_json(&s.trace, |index| self.positions.of(s.revision, index)),
                ),
                ("trace_truncated", Value::Bool(s.trace_truncated)),
                ("revision", number(s.revision)),
                ("warning", s.warning.map_or(Value::Null, text)),
                ("blame", s.blame.as_ref().map_or(Value::Null, blame)),
                (
                    "queries",
                    strings(s.queries.iter().map(|name| visible(name))),
                ),
            ])
        }))
    }
    /// What every page shows: counts and byte totals, which the dashboard takes rates of.
    fn summary(&self, instance: &Instance, host: &dyn Host) -> Value {
        let (shown, up, down) = self.monitor.summary();
        let recent = host_now() - std::time::Duration::from_secs(60 * 60);
        let errors = host
            .events()
            .iter()
            .filter(|event| event.level == "ERROR" && event.time >= recent)
            .count();
        obj([
            ("total_live", number(tracker(instance).len() as u64)),
            ("shown", number(shown as u64)),
            (
                "omitted",
                number(
                    self.monitor
                        .omitted
                        .load(std::sync::atomic::Ordering::Relaxed),
                ),
            ),
            ("up", number(up)),
            ("down", number(down)),
            ("errors", number(errors as u64)),
        ])
    }
}
/// The outbounds and endpoints that report a state of their own, such as a tunnel's peers.
fn outbounds(options: &Config, instance: &Instance) -> Value {
    let outbounds = options.outbounds.iter().enumerate();
    let tags = outbounds
        .map(|(i, (name, _))| ours_kernel::graph::effective_tag(name, i))
        .chain(options.endpoints.iter().map(|(name, _)| name.clone()));
    array(tags.filter_map(|tag| {
        let outbound = instance.dial_table().get(&tag)?;
        let status = outbound.status()?;
        Some(obj([
            ("tag", text(tag)),
            ("kind", text(outbound.kind())),
            ("status", status),
        ]))
    }))
}

fn groups(options: &Config, instance: &Instance) -> Value {
    array(
        options
            .outbounds
            .iter()
            .enumerate()
            .filter_map(|(i, (name, _))| {
                let tag = ours_kernel::graph::effective_tag(name, i);
                let outbound = instance.dial_table().get(&tag)?;
                let group = outbound.as_group()?;
                Some(obj([
                    ("tag", text(tag)),
                    ("kind", text(outbound.kind())),
                    ("members", strings(group.members())),
                    (
                        "tcp",
                        text(group.selected_for(Network::Tcp).unwrap_or_default()),
                    ),
                    (
                        "udp",
                        text(group.selected_for(Network::Udp).unwrap_or_default()),
                    ),
                    (
                        "chosen",
                        obj([
                            ("tcp", strings(group.chosen_for(Network::Tcp))),
                            ("udp", strings(group.chosen_for(Network::Udp))),
                        ]),
                    ),
                    (
                        "delays",
                        array(group.probe_delays().into_iter().map(|(tag, ms)| {
                            obj([
                                ("tag", text(tag)),
                                ("ms", ms.map_or(Value::Null, |ms| number(ms as u64))),
                            ])
                        })),
                    ),
                    ("pending", strings(group.pending())),
                    ("gone", group.gone().map_or(Value::Null, text)),
                    (
                        "probed_ms",
                        group.probed().map_or(Value::Null, |at| number(unix_ms(at))),
                    ),
                ]))
            }),
    )
}
/// `yaml` gives the place a rule is written at, if it is known.
fn trace_json(trace: &[ours_api::route::Traced], yaml: impl Fn(usize) -> Option<Value>) -> Value {
    let limit = ours_tracker::observe::TRACE_LIMIT;
    array(trace.iter().take(limit).map(|t| {
        let mut step = vec![
            Member::new("index", number(t.index as u64)),
            Member::new("rule", text(&t.rule)),
            Member::new("action", text(&t.action)),
            Member::new("matched", Value::Bool(t.matched)),
            Member::new("why", text(&t.why)),
        ];
        step.extend(yaml(t.index).map(|place| Member::new("yaml", place)));
        Value::Object(step)
    }))
}
/// Who refused a connection or failed to open it.
fn blame(blame: &Blame) -> Value {
    let index = |rule: &Option<usize>| rule.map_or(Value::Null, |index| number(index as u64));
    match blame {
        Blame::Rule(rule) => obj([("by", text("rule")), ("index", index(rule))]),
        Blame::Adblock(rule) => obj([("by", text("adblock")), ("rule", text(visible(rule)))]),
        Blame::Server { address, tag } => obj([
            ("by", text("server")),
            ("address", address.as_ref().map_or(Value::Null, text)),
            ("tag", text(tag)),
        ]),
        Blame::Site { address, tag } => obj([
            ("by", text("site")),
            ("address", text(visible(address))),
            ("tag", text(tag)),
        ]),
        Blame::Dns { upstream, rule } => obj([
            ("by", text("dns")),
            ("upstream", text(visible(upstream))),
            ("rule", index(rule)),
        ]),
        Blame::Group(tag) => obj([("by", text("group")), ("tag", text(tag))]),
    }
}
/// `value` as a member's YAML after its key: on the line, or indented below it.
fn member_text(key: &str, value: &str) -> String {
    if value.contains('\n') || value.starts_with("- ") {
        let indented: Vec<String> = value.lines().map(|line| format!("  {line}")).collect();
        format!("{key}:\n{}", indented.join("\n"))
    } else {
        format!("{key}: {value}")
    }
}

/// `source` with the member at `path` written as `value`, the members leading to it added when
/// missing.
fn draft_set(
    source: &str,
    path: &[ours_native_config::Segment],
    value: &str,
) -> Result<String, String> {
    use ours_native_config::Segment;
    if let Ok(edited) = ours_native_config::replace(source, path, value) {
        return Ok(edited);
    }
    let Some((Segment::Key(last), parent)) = path.split_last() else {
        return Err("a draft path names members".into());
    };
    if parent.is_empty() {
        return Ok(format!(
            "{}\n{}\n",
            source.trim_end(),
            member_text(last, value)
        ));
    }
    let member = member_text(last, value);
    let text = match ours_native_config::fragment(source, parent) {
        Ok(fragment) if !fragment.trim().is_empty() => format!("{fragment}\n{member}"),
        _ => member,
    };
    draft_set(source, parent, &text)
}

/// `source` with `item` added to the end of the list at `path`.
fn draft_append(
    source: &str,
    path: &[ours_native_config::Segment],
    item: &str,
) -> Result<String, String> {
    let mut items = Vec::new();
    let whole = ours_native_config::fragment(source, path)
        .unwrap_or_default()
        .trim()
        .to_string();
    if whole.starts_with('[') {
        // A flow list is written again as a block one; its items are taken as JSON.
        let Value::Array(values) = ours_json::parse(whole.as_bytes())
            .map_err(|_| "the list is written inline: edit it in the source")?
            .value
        else {
            return Err("not a list".into());
        };
        for value in values {
            let Value::String(text) = value.value else {
                return Err("the list is written inline: edit it in the source".into());
            };
            items.push(format!("- '{}'", text.replace('\'', "''")));
        }
        items.push(format!("- {item}"));
        return draft_set(source, path, &items.join("\n"));
    }
    // A block list is taken as written, comments between its items too; anything else becomes
    // a list of the one item.
    if whole.starts_with('-') {
        return draft_set(source, path, &format!("{whole}\n- {item}"));
    }
    draft_set(source, path, &format!("- {item}"))
}

/// Refuses a `source` that takes a variable of the environment the running configuration does
/// not: what loads it shows the values, and the process may hold others' secrets.
fn environment(source: &str, running: &str) -> Result<(), String> {
    let known = ours_native_config::variables(running);
    match ours_native_config::variables(source)
        .into_iter()
        .find(|name| !known.contains(name))
    {
        Some(name) => Err(format!(
            "`${{{name}}}`: the Admin API takes only the variables the running configuration uses"
        )),
        None => Ok(()),
    }
}

/// Where the object the dashboard names `id` is written in `source`.
fn origin(source: &str, id: &str, host: &dyn Host) -> Result<ours_native_config::Origin, String> {
    let (_, origins) = ours_native_config::load_located(source, &host.modules().decoders())
        .map_err(|error| error.located(source.as_bytes()))?;
    origins
        .into_iter()
        .find(|origin| origin.id == id)
        .ok_or_else(|| format!("{id}: not written in the configuration"))
}

/// Each object of the graph as written: its path and its YAML.
fn objects(source: &str, host: &dyn Host) -> Value {
    ours_native_config::objects(source, &host.modules().decoders())
        .unwrap_or_else(|_| Value::Object(Vec::new()))
}

fn graph(options: &Config) -> Value {
    use ours_api::component::ComponentKind;
    let graph = Graph::build(options);
    // Runtime-only DNS/route singletons are necessary for reload, not user-configured nodes.
    // Logging is a global setting and has no routing edges; keep it in the config editor.
    let visible = |kind: ComponentKind| match kind {
        ComponentKind::Log => false,
        ComponentKind::Dns => options.sections.sets("dns"),
        ComponentKind::Route => {
            options.sections.sets("route") || options.sections.sets("route.rules")
        }
        _ => true,
    };
    array(graph.components().filter(|c| visible(c.id.kind)).map(|c| {
        // A subscription's server is drawn under the subscription.
        let subscription = match c.id.kind {
            ComponentKind::Outbound => c.id.tag.split_once('/').map_or("", |(name, _)| name),
            _ => "",
        };
        obj([
            ("id", text(&c.id)),
            ("subscription", text(subscription)),
            ("kind", text(c.id.kind.name())),
            ("tag", text(&c.id.tag)),
            (
                "dependencies",
                strings(c.dependencies.iter().filter(|id| visible(id.kind))),
            ),
            (
                "unresolved",
                strings(
                    c.unresolved
                        .iter()
                        .map(|r| format!("{:?}: {}", r.kind, r.tag)),
                ),
            ),
        ])
    }))
}

fn tracker(instance: &ours_kernel::Instance) -> std::sync::Arc<ours_tracker::Tracker> {
    instance
        .service()
        .expect("the dispatcher module publishes its tracker")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::config::{Blocks, Decoded};
    use ours_config::options::{DirectOutboundOptions, LogOptions, RouteOptions};
    use ours_dns_types::options::DNSOptions;

    fn ids(config: &Config) -> Vec<String> {
        let Value::Array(nodes) = graph(config) else {
            panic!("graph array")
        };
        nodes
            .iter()
            .map(|n| string(&n.value, "id").unwrap().to_string())
            .collect()
    }

    #[test]
    fn implicit_runtime_singletons_are_not_config_nodes() {
        let mut config = Config::default();
        assert!(ids(&config).is_empty());
        config.outbounds.push((
            "direct".to_string(),
            Blocks::of("direct", Decoded::new(DirectOutboundOptions::default())),
        ));
        assert_eq!(ids(&config), ["outbound[direct]"]);
    }

    #[test]
    fn a_name_cannot_hide_or_reverse_itself_on_the_page() {
        assert_eq!(
            visible("ctl\u{1}\u{1b}[31m\u{202e}evil.test"),
            "ctl\\u{1}\\u{1b}[31m\\u{202e}evil.test"
        );
        assert_eq!(visible("пример.рф"), "пример.рф");
    }

    #[test]
    fn a_draft_gets_members_and_items_with_the_rest_kept() {
        let path = |text: &str| {
            text.split('.')
                .map(ours_native_config::Segment::key)
                .collect::<Vec<_>>()
        };
        let source = "# mine\nroute:\n  final:\n    outbound: direct\nadblock:\n  rules:\n    - '||a.example^'\n";
        let added = draft_append(source, &path("adblock.rules"), "'@@||b.example^'").unwrap();
        assert_eq!(
            added,
            "# mine\nroute:\n  final:\n    outbound: direct\nadblock:\n  rules:\n    - '||a.example^'\n    - '@@||b.example^'\n"
        );
        let off = draft_set(&added, &path("adblock.enabled"), "false").unwrap();
        assert!(off.ends_with("adblock:\n  rules:\n    - '||a.example^'\n    - '@@||b.example^'\n  enabled: false\n"), "{off}");
        let flow = draft_append(
            "adblock:\n  rules: [\"||a.example^\"]\n",
            &path("adblock.rules"),
            "'||c^'",
        )
        .unwrap();
        assert_eq!(
            flow,
            "adblock:\n  rules:\n    - '||a.example^'\n    - '||c^'\n"
        );
        let commented = draft_append(
            "adblock:\n  rules:\n    # ads\n    - '||a^'\n    # mine\n    - '||b^'\n",
            &path("adblock.rules"),
            "'||c^'",
        )
        .unwrap();
        assert_eq!(
            commented,
            "adblock:\n  rules:\n    # ads\n    - '||a^'\n    # mine\n    - '||b^'\n    - '||c^'\n"
        );
        let fresh = draft_append("route: {}\n", &path("adblock.rules"), "'||c^'").unwrap();
        assert_eq!(fresh, "route: {}\nadblock:\n  rules:\n    - '||c^'\n");
        // A list toggled in the dashboard is written whole, a bare URL becoming a block.
        let lists = "adblock:\n  lists:\n    oisd: https://big.oisd.nl\n    own:\n      path: /etc/block.txt\n";
        let off = draft_set(
            lists,
            &path("adblock.lists.oisd"),
            "url: 'https://big.oisd.nl'\nenabled: false",
        )
        .unwrap();
        assert_eq!(
            off,
            "adblock:\n  lists:\n    oisd:\n      url: 'https://big.oisd.nl'\n      enabled: false\n    own:\n      path: /etc/block.txt\n"
        );
    }

    #[test]
    fn explicit_dns_and_route_remain_visible_but_logging_is_not_a_route_node() {
        let mut config = Config::default();
        let dns = DNSOptions {
            raw: ours_dns_types::options::RawDNSOptions {
                reverse_mapping: true,
                ..Default::default()
            },
            ..Default::default()
        };
        config
            .sections
            .insert("dns", Decoded::new(dns).whole(ours_api::ComponentKind::Dns));
        config.sections.insert(
            "route",
            Decoded::new(RouteOptions {
                find_process: true,
                ..Default::default()
            }),
        );
        config.sections.insert(
            "log",
            Decoded::new(LogOptions {
                level: "info".to_string(),
                ..Default::default()
            }),
        );
        assert_eq!(ids(&config), ["dns", "route"]);
    }
}
