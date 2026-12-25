//! Admin API, version 1 under `/api/v1/`. Requests execute in the signal loop, so a change of
//! the configuration and a reload from a signal never interleave; what waits on the network
//! (a group's probe) answers from a task of its own.
use crate::history::History;
use crate::options::AdminRole;
use crate::positions::Positions;
use crate::{Event, Host, Running, preview};
use ours_api::Network;
use ours_api::config::Config;
use ours_api::dispatch::Why;
use ours_api::plan::Change;
use ours_json::{Member, Node, Value};
use ours_kernel::{Graph, Instance};
use ours_tracker::observe::Blame;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{sync::oneshot, time::Instant};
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
    /// A refusal that says which form signs in: with the name of a user, or with the token.
    pub(crate) fn sign_in(error: &str, users: bool) -> Self {
        let mode = if users { "users" } else { "token" };
        Self {
            status: 401,
            ..Self::json(obj([("error", text(error)), ("sign_in", text(mode))]))
        }
    }
    pub(crate) fn session(token: &str, name: &str, role: AdminRole) -> Self {
        Self::json(obj([
            ("token", text(token)),
            ("name", text(name)),
            ("role", text(role.as_str())),
        ]))
    }
    pub(crate) fn closed(closed: bool) -> Self {
        Self::json(obj([("closed", Value::Bool(closed))]))
    }
}
/// Where the API is served; a change that breaks clients takes the next number.
pub(crate) const PREFIX: &str = "/api/v1/";
const VERSION: u64 = 1;
/// The longest file `disk` shows: what a request may carry back.
const SHOWN_FILE: u64 = 2 << 20;
/// Past this a file is not a configuration.
const LARGEST_FILE: u64 = 64 << 20;
const MAX_IDS: usize = 4096;
const MAX_STEPS: usize = 100;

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
const CONFLICT: &str = "conflict: running configuration changed; refresh before applying";
const NOWHERE: &str = "nowhere to save: the configuration came from several files or stdin";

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
pub(crate) fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    match get(v, key) {
        Some(Value::String(s)) => Ok(s),
        _ => Err(format!("missing string: {key}")),
    }
}
/// A whole number between `least` and `most`.
fn within(value: &Value, least: u64, most: u64) -> Option<u64> {
    let Value::Number(value) = value else {
        return None;
    };
    let value = value.as_str().parse().ok()?;
    (least..=most).contains(&value).then_some(value)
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
    started_ms: u64,
    /// Set while what runs waits to be confirmed: `previous` comes back after it.
    trial: Option<Trial>,
    /// Why the file was not taken when last read again.
    file_error: Option<FileError>,
    /// The clients of the configuration, worked out for this revision.
    roster: Option<(u64, Value)>,
}
#[derive(Clone, Copy)]
struct Trial {
    until: Instant,
    until_ms: u64,
}
impl Trial {
    fn json(self) -> Value {
        obj([("until_ms", number(self.until_ms))])
    }
}
#[derive(Debug, PartialEq)]
struct FileError {
    path: String,
    place: Option<(u64, u64)>,
    message: String,
}
impl FileError {
    /// `error` as reading the configuration at `path`, a file or a directory with one, tells it:
    /// `path: line:column: message`, then the line itself.
    fn new(path: &str, error: &str) -> Self {
        let error = error.lines().next().unwrap_or_default();
        let (path, message) = match error.strip_prefix(path) {
            Some(rest) if rest.starts_with([':', '/']) => match rest.split_once(": ") {
                Some((name, message)) => (format!("{path}{name}"), message),
                None => (path.to_string(), error),
            },
            _ => (path.to_string(), error),
        };
        let mut parts = message.splitn(3, ':');
        let mut place = || parts.next()?.parse::<u64>().ok();
        match (place(), place()) {
            (Some(line), Some(column)) => Self {
                path,
                place: Some((line, column)),
                message: parts.next().unwrap_or_default().trim_start().to_string(),
            },
            _ => Self {
                path,
                place: None,
                message: message.to_string(),
            },
        }
    }
    fn json(&self) -> Value {
        let at = |place: Option<u64>| place.map_or(Value::Null, number);
        obj([
            ("path", text(&self.path)),
            ("line", at(self.place.map(|(line, _)| line))),
            ("column", at(self.place.map(|(_, column)| column))),
            ("message", text(&self.message)),
        ])
    }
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
            started_ms: unix_ms(host_now()),
            trial: None,
            file_error: None,
            roster: None,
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
    /// Counts what the WireGuard peers moved, before and after each switch: a device built anew
    /// counts from zero, which shows only while it counts less than the one before it.
    pub fn count_peers(&self, running: &Running, instance: &Instance) {
        crate::clients::gather(&self.monitor, &running.options, instance);
    }
    /// `running` was read again from its file, replacing `previous`.
    pub fn reloaded(&mut self, previous: Running, running: &Running) {
        self.previous = Some(previous);
        if let Some((_, bytes)) = &mut self.disk {
            *bytes = running.source.as_bytes().to_vec();
        }
        self.trial = None;
        self.file_error = None;
        self.switched(Some(running));
    }
    /// The configuration at `path` was read again and not taken: `error` says why.
    pub fn reload_failed(&mut self, path: &str, error: &str) {
        self.file_error = Some(FileError::new(path, error));
    }
    /// The same text loads to other options now that its subscriptions changed: there is
    /// nothing to roll back to or save.
    pub fn refresh(&mut self) {
        self.switched(None);
    }
    /// Until when what runs waits to be confirmed.
    pub fn trial_ends(&self) -> Option<Instant> {
        self.trial.map(|trial| trial.until)
    }
    /// Brings back what ran before an apply nobody confirmed; true when it did.
    pub async fn end_trial(
        &mut self,
        running: &mut Running,
        instance: &mut Instance,
        host: &dyn Host,
    ) -> bool {
        self.trial = None;
        match self.restore(running, instance, host).await {
            Ok(_) => {
                tracing::warn!("the applied version was not confirmed: the previous one is back");
                true
            }
            Err(error) => {
                tracing::error!(
                    "the applied version was not confirmed, and the previous one does not come back: {error}"
                );
                false
            }
        }
    }
    /// Whether the file `save` writes holds what runs, so reading it again changes nothing; an
    /// error it had is mended then.
    pub fn on_disk(&mut self, running: &Running) -> bool {
        let same = self.disk.as_ref().is_some_and(|(path, expected)| {
            *expected == running.source.as_bytes()
                && std::fs::read(path).is_ok_and(|bytes| bytes == *expected)
        });
        if same {
            self.file_error = None;
        }
        same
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
                Ok((outbound, wait)) => {
                    ours_api::task::spawn(async move {
                        let probed =
                            tokio::time::timeout(wait.unwrap_or(Duration::from_secs(8)), async {
                                let group =
                                    outbound.as_group().ok_or("outbound has no active probes")?;
                                group.probe_once().await
                            })
                            .await;
                        let checked =
                            |checked| Reply::json(obj([("checked", Value::Bool(checked))]));
                        let reply = match probed {
                            Ok(Ok(_)) => checked(true),
                            Ok(Err(error)) => Reply::error(400, &error),
                            // The probe goes on without the one who asked.
                            Err(_) if wait.is_some() => checked(false),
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
    /// The group a probe request names and how long its client waits, if it says so; a request
    /// that does not is to be current.
    fn prober(
        &self,
        body: &[u8],
        instance: &Instance,
    ) -> Result<(Arc<dyn ours_api::Outbound>, Option<Duration>), String> {
        let body = ours_json::parse(body).map_err(|e| e.to_string())?.value;
        let wait = match get(&body, "wait_ms") {
            None => None,
            Some(wait) => Some(
                within(wait, 100, 8000)
                    .map(Duration::from_millis)
                    .ok_or("wait_ms: expected 100 to 8000")?,
            ),
        };
        if wait.is_none() && string(&body, "revision")? != self.revision() {
            return Err(CONFLICT.into());
        }
        let group = instance
            .dial_table()
            .get(string(&body, "group")?)
            .ok_or("unknown group")?;
        Ok((group, wait))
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
                    ("started_ms", number(self.started_ms)),
                    (
                        "admin",
                        obj([
                            (
                                "mode",
                                text(match preview::admin(&running.options).users.is_empty() {
                                    true => "token",
                                    false => "users",
                                }),
                            ),
                            ("listen", text(host.listening())),
                        ]),
                    ),
                    ("confirm", self.trial.map_or(Value::Null, Trial::json)),
                    (
                        "file_error",
                        self.file_error
                            .as_ref()
                            .map_or(Value::Null, FileError::json),
                    ),
                    (
                        "adblock",
                        adblock(instance)
                            .and_then(|adblock| adblock.get("summary").ok())
                            .unwrap_or(Value::Null),
                    ),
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
                "disk" => {
                    let (path, source) = self.file(SHOWN_FILE)?;
                    Ok(obj([
                        ("file", text(source)),
                        ("path", text(path.display())),
                    ]))
                }
                "clients" => self.people(running, instance, host),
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
        match route {
            "confirm" => {
                return Ok(obj([(
                    "confirmed",
                    Value::Bool(self.trial.take().is_some()),
                )]));
            }
            "generate" => {
                if string(&body, "for") != Ok("reality") {
                    return Err("generate: expected reality".into());
                }
                return Ok(host
                    .clients(route, &body, &running.options, &running.source)?
                    .value);
            }
            "locate" => {
                let source = string(&body, "source")?;
                let path = path(get(&body, "path"))?;
                let (line, column) = ours_native_config::position(source, &path)
                    .map_err(|e| e.located(source.as_bytes()))?;
                return Ok(obj([
                    ("line", number(line as u64)),
                    ("column", number(column as u64)),
                ]));
            }
            "close" if get(&body, "ids").is_some() => {
                let Some(Value::Array(ids)) = get(&body, "ids") else {
                    return Err("ids: expected a list of connection ids".into());
                };
                if ids.len() > MAX_IDS {
                    return Err(format!("ids: at most {MAX_IDS}"));
                }
                let ids = ids
                    .iter()
                    .map(|id| match &id.value {
                        Value::String(id) => id.parse().ok(),
                        _ => None,
                    })
                    .collect::<Option<std::collections::HashSet<usize>>>()
                    .ok_or("invalid connection id")?;
                let closed = self.close(instance, &ids);
                return Ok(obj([("closed", number(closed))]));
            }
            _ => {}
        }
        if string(&body, "revision")? != self.revision() {
            return Err(CONFLICT.into());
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
                    (
                        "people",
                        preview::people(&running.options, &options, &tracker(instance)),
                    ),
                    ("admin", preview::sign_in(&running.options, &options, host)),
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
                let confirm = get(&body, "confirm")
                    .map(|confirm| {
                        within(confirm, 10, 600).ok_or("confirm: expected 10 to 600 seconds")
                    })
                    .transpose()?;
                let source = string(&body, "source")?.to_string();
                let options = host.load(&source)?;
                let mut applied = self
                    .apply(Running { options, source }, running, instance, host)
                    .await?;
                if let (Some(seconds), Value::Object(members)) = (confirm, &mut applied) {
                    let trial = Trial {
                        until: Instant::now() + Duration::from_secs(seconds),
                        until_ms: unix_ms(host_now()) + seconds * 1000,
                    };
                    self.trial = Some(trial);
                    members.push(Member::new("confirm", trial.json()));
                }
                Ok(applied)
            }
            "rollback" => self.restore(running, instance, host).await,
            "reload" => self.reload(running, instance, host).await,
            "save" => {
                let backup = self.save(running)?;
                Ok(obj([
                    ("saved", Value::Bool(true)),
                    ("backup", backup.map_or(Value::Null, text)),
                ]))
            }
            "dns" => {
                let name = string(&body, "name")?.trim().trim_end_matches('.');
                if name.is_empty() {
                    return Err("name: expected a domain".into());
                }
                let mut flags = flags(&body, &["inbound", "source", "type"]);
                flags.insert("dns".to_string(), name.to_lowercase());
                if !flags.contains_key("inbound")
                    && let Some(listener) = dns_listener(&running.source, host)
                {
                    flags.insert("inbound".to_string(), listener);
                }
                let explained = host.explain_dns(instance, &running.options, &flags)?;
                let filter = match adblock(instance) {
                    None => Value::Null,
                    Some(_) if explained.skip_adblock => obj([
                        ("result", text("not_checked")),
                        ("rule", Value::Null),
                        ("list", Value::Null),
                        ("target", Value::Null),
                        ("reason", text("skip_adblock")),
                        ("who", Value::Null),
                    ]),
                    Some(adblock) => {
                        let mut question = vec![
                            Member::new("domain", text(&flags["dns"])),
                            Member::new("qtype", text(&explained.query_type)),
                        ];
                        if let Some(source) = flags.get("source") {
                            question.push(Member::new("client", text(source)));
                        }
                        adblock.post("check", &Value::Object(question))?
                    }
                };
                let rule = explained
                    .rule
                    .and_then(|index| explained.trace.iter().find(|step| step.index == index));
                Ok(obj([
                    ("name", text(&flags["dns"])),
                    ("type", text(&explained.query_type)),
                    (
                        "rule",
                        rule.map_or(Value::Null, |step| {
                            obj([
                                ("index", number(step.index as u64)),
                                ("text", text(&step.rule)),
                                ("action", text(&step.action)),
                            ])
                        }),
                    ),
                    ("trace", trace_json(&explained.trace, |_| None)),
                    ("upstream", explained.upstream.map_or(Value::Null, text)),
                    ("adblock", filter),
                ]))
            }
            "route" => {
                let mut flags = flags(
                    &body,
                    &[
                        "inbound",
                        "destination",
                        "network",
                        "source",
                        "protocol",
                        "domain",
                        "client",
                        "user",
                    ],
                );
                if let Some(source) = flags.get_mut("source")
                    && let Ok(ip) = source.parse::<std::net::IpAddr>()
                {
                    *source = std::net::SocketAddr::new(ip, 0).to_string();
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
                if self.close(instance, &[id].into()) == 0 {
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
                // The rest of the draft's text stays as written.
                let source = string(&body, "source")?;
                // A draft that is not YAML is told of with the place, before any step.
                ours_native_config::position(source, &[])
                    .map_err(|e| e.located(source.as_bytes()))?;
                let edited = match get(&body, "steps") {
                    None => step(source, &body)?,
                    Some(Value::Array(steps)) if steps.len() <= MAX_STEPS => {
                        let mut edited = source.to_string();
                        for (index, next) in steps.iter().enumerate() {
                            edited = step(&edited, &next.value)
                                .map_err(|error| format!("steps[{index}]: {error}"))?;
                        }
                        edited
                    }
                    Some(_) => {
                        return Err(format!("steps: expected a list of at most {MAX_STEPS}"));
                    }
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
    /// The clients with what each does now. The page asks every two seconds, so who they are is
    /// worked out once for a revision; a `config_file` may stop being writable without one.
    fn people(
        &mut self,
        running: &Running,
        instance: &Instance,
        host: &dyn Host,
    ) -> Result<Value, String> {
        let ask = |action: &str, body: &Value| {
            host.clients(action, body, &running.options, &running.source)
                .map(|reply| reply.value)
        };
        let roster = match self.roster.take() {
            Some((revision, roster)) if revision == self.revision => roster,
            _ => ask("list", &Value::Null)?,
        };
        let now = unix_ms(host_now());
        let mut live =
            crate::clients::live(&roster, &self.monitor, &running.options, instance, now);
        self.roster = Some((self.revision, roster));
        let Value::Array(entries) = &mut live else {
            return Ok(live);
        };
        for entry in entries {
            if string(&entry.value, "config_file").is_err() {
                continue;
            }
            let writable = ask("writable", &entry.value)?;
            if let Value::Object(members) = &mut entry.value
                && let Some(member) = members.iter_mut().find(|member| member.key == "writable")
            {
                member.value.value = writable;
            }
        }
        Ok(live)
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
        let who = string(body, "tag")
            .ok()
            .zip(string(body, "client").ok())
            .filter(|_| matches!(action, "remove" | "enable" | "rekey"));
        if let Some((tag, client)) = who
            && string(body, "revision").is_ok_and(|seen| seen != self.revision())
            && preview::goes_by_place(&running.options, tag, client)
        {
            return Err(format!(
                "conflict: the clients changed, and `{client}` goes by its place among them"
            ));
        }
        let people = match who {
            Some(_) => self.people(running, instance, host)?,
            None => Value::Null,
        };
        let known = who.and_then(|(tag, client)| crate::clients::find(&people, tag, client));
        let reply = host.clients(action, body, &running.options, &running.source)?;
        let mut warnings = reply.warnings;
        let mut saved = self.saved(running);
        let mut closed = 0;
        let changed = reply.source.is_some() || reply.file.is_some();
        if changed {
            let source = reply
                .source
                .clone()
                .unwrap_or_else(|| running.source.clone());
            let applied = async {
                environment(&source, &running.source)?;
                let options = host.load(&source)?;
                self.apply(Running { options, source }, running, instance, host)
                    .await
            }
            .await;
            let applied = match (applied, &reply.file) {
                (Ok(applied), _) => applied,
                (Err(error), Some((path, previous))) => {
                    // What runs does not know the change, so the file must not hold it either.
                    ours_journal::journal::replace(path, previous.as_bytes()).map_err(|kept| {
                        format!("{error}; {} keeps the change: {kept}", path.display())
                    })?;
                    return Err(error);
                }
                (Err(error), None) => return Err(error),
            };
            if let Some(Value::Number(count)) = get(&applied, "closed") {
                closed = count.as_str().parse().unwrap_or(0);
            }
            if reply.source.is_some() {
                let written = match saved {
                    true => self.save(running).map(drop),
                    false => self.untouched(),
                };
                if let Err(error) = written {
                    saved = false;
                    warnings.push(format!(
                        "not saved: {error}; the change lasts until the process restarts"
                    ));
                } else if !saved {
                    warnings.push("not saved: the running configuration has changes that are not saved; save it from the configuration page".into());
                }
            }
        }
        let Value::Object(mut members) = reply.value else {
            return Ok(reply.value);
        };
        if let Some((tag, _)) = who {
            let (name, sessions) = known.unwrap_or_default();
            if action == "remove" {
                self.monitor.usage.forget(tag, &name);
            }
            let sessions = if changed { sessions } else { 0 };
            members.push(Member::new("sessions", number(sessions)));
            members.push(Member::new("closed", number(closed)));
        }
        if action != "export" {
            members.push(Member::new("saved", Value::Bool(saved)));
        }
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
        self.count_peers(running, instance);
        let reloaded = host.apply(&next.options, instance).await?;
        self.previous = Some(std::mem::replace(running, next));
        self.count_peers(running, instance);
        self.trial = None;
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
    /// Goes back to what ran before the last change.
    async fn restore(
        &mut self,
        running: &mut Running,
        instance: &mut Instance,
        host: &dyn Host,
    ) -> Result<Value, String> {
        let mut previous = self.previous.clone().ok_or("no previous configuration")?;
        // Its subscriptions may hold other servers by now. An endpoint stays as it ran: its
        // `config_file` may be what the last change was made in.
        if let Ok(mut options) = host.load(&previous.source) {
            options.endpoints = previous.options.endpoints;
            previous.options = options;
        }
        self.apply(previous, running, instance, host).await
    }
    /// Applies the configuration as it is in the file now.
    async fn reload(
        &mut self,
        running: &mut Running,
        instance: &mut Instance,
        host: &dyn Host,
    ) -> Result<Value, String> {
        let shown = self.disk.as_ref().ok_or(NOWHERE)?.0.display().to_string();
        let (path, source) = self
            .file(LARGEST_FILE)
            .inspect_err(|error| self.reload_failed(&shown, error))?;
        // The file is the owner's own: unlike a draft it may take any variable.
        let applied = async {
            if let Some(hint) = ours_native_config::foreign_format(source.as_bytes()) {
                return Err(hint);
            }
            let options = host.load(&source)?;
            let next = Running {
                options,
                source: source.clone(),
            };
            self.apply(next, running, instance, host)
                .await
                .map_err(|error| placed(&source, error, host))
        }
        .await;
        match &applied {
            Ok(_) => {
                self.disk = Some((path, source.into_bytes()));
                self.file_error = None;
            }
            Err(error) => self.reload_failed(&shown, error),
        }
        applied
    }
    /// The one file the configuration came from, up to `largest` bytes, as it is now.
    fn file(&self, largest: u64) -> Result<(std::path::PathBuf, String), String> {
        use std::io::Read;
        let (path, _) = self.disk.as_ref().ok_or(NOWHERE)?;
        let shown = path.display();
        let unread = |e: std::io::Error| format!("read {shown}: {e}");
        // Not opened before it is known to be a file: a pipe would hold the thread.
        if !std::fs::metadata(path).map_err(unread)?.is_file() {
            return Err(format!("read {shown}: not a regular file"));
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(largest + 1).read_to_end(&mut bytes))
            .map_err(unread)?;
        if bytes.len() as u64 > largest {
            return Err(format!("read {shown}: larger than {} MiB", largest >> 20));
        }
        let source = String::from_utf8(bytes).map_err(|e| format!("read {shown}: {e}"))?;
        Ok((path.clone(), source))
    }
    /// Whether the file is still what it was read or written as, so it may be written over.
    fn untouched(&self) -> Result<(), String> {
        use std::fs;
        let (path, expected) = self.disk.as_ref().ok_or(NOWHERE)?;
        let meta = fs::symlink_metadata(path).map_err(|e| unwritten(path, &e))?;
        if !meta.is_file() {
            return Err("save requires a regular configuration file, not a symlink".into());
        }
        if fs::read(path).map_err(|e| unwritten(path, &e))? != *expected {
            return Err("conflict: file changed on disk; refusing to overwrite".into());
        }
        Ok(())
    }
    /// Writes what runs to the file, a copy of what the file held next to it first; the name of
    /// the copy, or `None` when the file holds this already.
    fn save(&mut self, running: &Running) -> Result<Option<String>, String> {
        self.untouched()?;
        let (path, expected) = self.disk.as_mut().ok_or(NOWHERE)?;
        let mut copied = None;
        if *expected != running.source.as_bytes() {
            let mut copy = path.clone().into_os_string();
            copy.push(".bak");
            let copy = std::path::PathBuf::from(copy);
            ours_journal::journal::replace_like(&copy, path, expected)
                .map_err(|e| unwritten(&copy, &e))?;
            ours_journal::journal::replace(path, running.source.as_bytes())
                .map_err(|e| unwritten(path, &e))?;
            *expected = running.source.as_bytes().to_vec();
            copied = copy
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
        }
        // Saved is confirmed.
        self.trial = None;
        self.file_error = None;
        Ok(copied)
    }
    /// Closes the live connections of `ids`; how many there were.
    fn close(&self, instance: &Instance, ids: &std::collections::HashSet<usize>) -> u64 {
        let mut closed = 0;
        tracker(instance).for_each(|c| {
            let id = c.metadata.id;
            if ids.contains(&id) {
                c.close();
                self.monitor.update(id, |s| {
                    s.state = "closed".into();
                    s.reason = "dashboard".into();
                });
                closed += 1;
            }
        });
        closed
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
                ("user", text(self.history.user(m))),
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
/// The members of `body` named in `keys` that say something.
fn flags(body: &Value, keys: &[&str]) -> HashMap<String, String> {
    keys.iter()
        .filter_map(|key| Some((key.to_string(), string(body, key).ok()?.to_string())))
        .filter(|(_, value)| !value.is_empty())
        .collect()
}

/// A path into the YAML: `route.rules[3]`, or a list of keys and item numbers, which a key with
/// a dot takes.
fn path(value: Option<&Value>) -> Result<Vec<ours_native_config::Segment>, String> {
    use ours_native_config::Segment;
    const EXPECTED: &str = "path: expected a string or a list of keys and item numbers";
    match value {
        Some(Value::String(path)) => {
            let mut segments = Vec::new();
            for key in path.split('.') {
                let (key, items) = match key.split_once('[') {
                    Some((key, items)) if items.ends_with(']') => (key, items),
                    _ => (key, ""),
                };
                segments.push(Segment::key(key));
                for item in items.split_terminator(']') {
                    let item = item.trim_start_matches('[');
                    segments.push(Segment::Index(item.parse().map_err(|_| EXPECTED)?));
                }
            }
            Ok(segments)
        }
        Some(Value::Array(segments)) => segments
            .iter()
            .map(|segment| match &segment.value {
                Value::String(key) => Ok(Segment::key(key)),
                Value::Number(index) => {
                    let index = index.as_str().parse().map_err(|_| EXPECTED)?;
                    Ok(Segment::Index(index))
                }
                _ => Err(EXPECTED.into()),
            })
            .collect(),
        _ => Err(EXPECTED.into()),
    }
}

/// `source` after one edit of a draft: a value set, or an item added or removed, at a path.
fn step(source: &str, step: &Value) -> Result<String, String> {
    let path = path(get(step, "path"))?;
    // A string is YAML text as it is.
    let value = || match get(step, "value") {
        Some(Value::String(text)) => Ok(text.clone()),
        Some(value) => Ok(ours_native_config::block(value)),
        None => Err("missing value".to_string()),
    };
    let edited = match string(step, "op")? {
        "set" => {
            let expanded = match (string(step, "short"), path.split_last()) {
                (Ok(key), Some((_, parent))) => ours_native_config::expand(source, parent, key),
                _ => Ok(source.to_string()),
            };
            let value = value()?;
            expanded.and_then(|source| ours_native_config::set(&source, &path, &value))
        }
        "append" => {
            let index = get(step, "index")
                .map(|index| within(index, 0, u32::MAX.into()).ok_or("index: expected a number"))
                .transpose()?
                .map(|index| index as usize);
            ours_native_config::insert(source, &path, index, &value()?)
        }
        "remove" => ours_native_config::remove(source, &path),
        other => return Err(format!("unknown draft operation: {other}")),
    };
    edited.map_err(|e| e.message)
}

/// Why `path` was not written, in words the dashboard knows for what a person can mend.
fn unwritten(path: &std::path::Path, error: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem => {
            format!("write {}: permission denied", path.display())
        }
        _ => format!("write {}: {error}", path.display()),
    }
}

/// A build error of `source` with the place in it of what the error names.
fn placed(source: &str, error: String, host: &dyn Host) -> String {
    ours_native_config::load_located(source, &host.modules().decoders())
        .ok()
        .and_then(|(_, origins)| ours_native_config::place(source, &origins, &error))
        .map_or(error, |placed| placed.located(source.as_bytes()))
}

/// The inbound that stands for `dns.listen`.
fn dns_listener(source: &str, host: &dyn Host) -> Option<String> {
    let (_, origins) = ours_native_config::load_located(source, &host.modules().decoders()).ok()?;
    origins.iter().find_map(|origin| {
        let name = origin.id.strip_prefix("inbound[")?.strip_suffix(']')?;
        (origin.path.first() == Some(&ours_native_config::Segment::key("dns")))
            .then(|| name.to_string())
    })
}

fn adblock(instance: &Instance) -> Option<Arc<dyn ours_api::admin::Endpoints>> {
    instance
        .service::<ours_api::admin::Admin>()?
        .get("adblock")
        .cloned()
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

pub(crate) fn tracker(instance: &ours_kernel::Instance) -> std::sync::Arc<ours_tracker::Tracker> {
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

    fn json(text: &str) -> Value {
        ours_json::parse(text.as_bytes()).unwrap().value
    }

    #[test]
    fn a_step_takes_yaml_text_or_a_value() {
        let source = "adblock:\n  lists:\n    oisd: ${LIST}\n  rules: ['||a^']\n";
        for (asked, expected) in [
            (
                r#"{"op": "append", "path": "adblock.rules", "value": "'||c^'"}"#,
                "adblock:\n  lists:\n    oisd: ${LIST}\n  rules:\n    - '||a^'\n    - '||c^'\n",
            ),
            (
                r#"{"op": "append", "path": ["route", "rules"], "index": 0, "value": {"match": {"domain_suffix": "example.org"}, "to": "block"}}"#,
                "adblock:\n  lists:\n    oisd: ${LIST}\n  rules: ['||a^']\nroute:\n  rules:\n    - match:\n        domain_suffix: example.org\n      to: block\n",
            ),
            (
                r#"{"op": "set", "path": ["adblock", "lists", "a.b"], "value": {"url": "https://lists.example.org/extra.txt"}}"#,
                "adblock:\n  lists:\n    oisd: ${LIST}\n    a.b:\n      url: https://lists.example.org/extra.txt\n  rules: ['||a^']\n",
            ),
            (
                r#"{"op": "set", "path": "adblock.lists.oisd.enabled", "short": "url", "value": false}"#,
                "adblock:\n  lists:\n    oisd:\n      url: ${LIST}\n      enabled: false\n  rules: ['||a^']\n",
            ),
            (
                r#"{"op": "remove", "path": "adblock.rules[0]"}"#,
                "adblock:\n  lists:\n    oisd: ${LIST}\n  rules: []\n",
            ),
        ] {
            assert_eq!(
                step(source, &json(asked)).as_deref(),
                Ok(expected),
                "{asked}"
            );
        }
        for (asked, expected) in [
            (
                r#"{"op": "set", "path": "adblock.lists.oisd.enabled", "value": false}"#,
                "is one value",
            ),
            (
                r#"{"op": "remove", "path": ["adblock", "rules", 4]}"#,
                "no item 4",
            ),
            (
                r#"{"op": "append", "path": "adblock.rules", "index": -1, "value": "x"}"#,
                "index:",
            ),
            (r#"{"op": "set", "path": "a"}"#, "missing value"),
            (r#"{"op": "set", "path": [true], "value": 1}"#, "path:"),
            (
                r#"{"op": "drop", "path": "a"}"#,
                "unknown draft operation: drop",
            ),
        ] {
            let error = step(source, &json(asked)).unwrap_err();
            assert!(error.contains(expected), "{asked}: {error}");
        }
    }

    #[test]
    fn a_file_error_is_told_with_its_place() {
        let path = "/etc/ours/config.yaml";
        for (given, error, expected) in [
            (
                path,
                "/etc/ours/config.yaml: 12:3: unknown field `lvel`: did you mean `level`?\n   |\n12 |   lvel: info",
                (
                    path,
                    Some((12, 3)),
                    "unknown field `lvel`: did you mean `level`?",
                ),
            ),
            (
                path,
                "4:1: expected a value",
                (path, Some((4, 1)), "expected a value"),
            ),
            (
                "/etc/ours",
                "/etc/ours/config.yaml: 2:5: expected a value",
                (path, Some((2, 5)), "expected a value"),
            ),
            (
                path,
                "read config at /etc/ours/config.yaml: No such file or directory (os error 2)",
                (
                    path,
                    None,
                    "read config at /etc/ours/config.yaml: No such file or directory (os error 2)",
                ),
            ),
            (
                path,
                "outbound `a`: 1:2 is odd",
                (path, None, "outbound `a`: 1:2 is odd"),
            ),
        ] {
            let (path, place, message) = expected;
            let expected = FileError {
                path: path.into(),
                place,
                message: message.into(),
            };
            assert_eq!(FileError::new(given, error), expected, "{error}");
        }
    }

    #[test]
    fn a_file_that_may_not_be_written_is_told_in_one_way() {
        use std::io::{Error, ErrorKind};
        let path = std::path::Path::new("/etc/ours/config.yaml");
        for kind in [ErrorKind::PermissionDenied, ErrorKind::ReadOnlyFilesystem] {
            assert_eq!(
                unwritten(path, &Error::from(kind)),
                "write /etc/ours/config.yaml: permission denied"
            );
        }
        let full = unwritten(path, &Error::from(ErrorKind::StorageFull));
        assert!(full.starts_with("write /etc/ours/config.yaml: "), "{full}");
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
