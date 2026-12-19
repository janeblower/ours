//! The DNS router (`dns/router.go` in sing-box 1.14.4): walks the DNS rules to pick a server
//! for each query, asks it through the cache, and looks up addresses the same way.
//!
//! Rules are walked in one of two modes, picked from the rules and the rule-sets they refer to.
//! In the current one, `evaluate` asks a server and leaves the answer for later rules to match
//! on (`match_response`) and `respond` with; a `race` rule waits on its answers while the walk
//! goes on, and the first final rule to be decided wins. The deprecated legacy mode instead
//! matches a rule without its address conditions, asks its server, and goes on to the next
//! rule when the answer fails them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use ours_api::Metadata;
use ours_api::dns::{RealAnswer, RealAnswers};
use ours_api::options::DomainStrategy;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tracing::{debug, error, info, warn};

use crate::client::{Checker, Client, Error, QueryOptions, Server, Subnet, join_families};
use crate::fakeip::{FakeIp, Lookup};
use crate::message::{
    Message, Name, Question, RCODE_FORMAT_ERROR, RCODE_REFUSED, RCODE_SUCCESS, TYPE_A, TYPE_AAAA,
    TYPE_HTTPS, TYPE_SVCB,
};
use ours_dns_types::filter::{Answered, Asked, Checked, Filter};
use ours_dns_types::options::SkipFilter;

use crate::rules::{
    Action, LEGACY_ADDRESS_FILTER, LEGACY_RULE_STRATEGY, LookupOptions, Mode, Query, Responses,
    Rules,
};

/// The longest TTL of a real answer to a query labeled `fakeip`.
const REAL_TTL_MAX: u32 = 60;

const RESPOND_MISSING: &str =
    "respond action requires an evaluated response from a preceding evaluate action";

/// One rule as an explanation saw it; `matched` is `None` when only an answer could tell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub index: usize,
    pub rule: String,
    pub action: String,
    pub matched: Option<bool>,
    pub why: String,
}

/// Where a query would go, and which rules said so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explained {
    pub legacy: bool,
    pub steps: Vec<Step>,
    pub decision: String,
}

/// How a walk through the rules ended.
#[derive(Debug)]
pub enum Outcome {
    Response(Message, Option<Server>),
    /// `reject`: refused, or dropped without an answer.
    Rejected {
        drop: bool,
        response: Option<Message>,
    },
    Failed(String),
}

/// A server's failure with the rule that chose the server, for the one line that reports it.
fn decided_by(rule: Option<usize>, error: impl std::fmt::Display) -> String {
    match rule {
        Some(index) => format!("dns rule[{index}]: {error}"),
        None => format!("dns.final: {error}"),
    }
}

/// The domains addresses were answered for, for as long as their TTL (`reverse_mapping`).
struct ReverseMapping {
    entries: HashMap<IpAddr, (String, Instant)>,
}

const REVERSE_CAPACITY: usize = 1024;

impl ReverseMapping {
    fn add(&mut self, ip: IpAddr, domain: String, ttl: u32) {
        let now = Instant::now();
        if self.entries.len() >= REVERSE_CAPACITY && !self.entries.contains_key(&ip) {
            self.entries.retain(|_, (_, expires)| *expires > now);
            if self.entries.len() >= REVERSE_CAPACITY {
                let oldest = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (_, expires))| *expires)
                    .map(|(ip, _)| *ip);
                if let Some(oldest) = oldest {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.entries
            .insert(ip, (domain, now + Duration::from_secs(u64::from(ttl))));
    }

    fn get(&self, ip: IpAddr) -> Option<String> {
        self.entries
            .get(&ip)
            .filter(|(_, expires)| *expires > Instant::now())
            .map(|(domain, _)| domain.clone())
    }
}

pub struct Router {
    servers: HashMap<String, Server>,
    default: Server,
    client: Arc<Client>,
    rules: Arc<dyn Rules>,
    mode: Mutex<Mode>,
    strategy: DomainStrategy,
    reverse: Option<Mutex<ReverseMapping>>,
    /// With `auto_nft` and `fakeip_for_direct: false`, what may be answered for real.
    real: RwLock<Option<Arc<dyn RealAnswers>>>,
    /// What client queries pass on their way to an upstream, and what skips it.
    filter: RwLock<Option<Arc<dyn Filter>>>,
    skip: SkipFilter,
}

/// A client's query on its way past the filter: asked once, when an upstream is about to be,
/// or after the answer when the rules got it otherwise.
struct Gate<'a> {
    filter: Arc<dyn Filter>,
    message: &'a Message,
    metadata: Option<&'a Metadata>,
    started: Instant,
    cached: AtomicBool,
    blocked: AtomicBool,
    checked: Mutex<Option<(String, bool, Checked)>>,
}

impl Gate<'_> {
    /// The answer the filter gives instead of `server`, which rule `rule` picked.
    fn check(
        &self,
        router: &Router,
        server: Option<&Server>,
        rule: Option<usize>,
    ) -> Option<Message> {
        let mut checked = self
            .checked
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if checked.is_some() {
            return None;
        }
        let upstream = server.map_or(String::new(), |server| server.tag().to_string());
        let skipped = server.is_none()
            || router.skip.upstreams.contains(&upstream)
            || rule.is_some_and(|rule| router.skip.rules.contains(&rule));
        let asked = Asked {
            message: self.message,
            metadata: self.metadata,
            upstream: &upstream,
            skipped,
        };
        let mut result = if skipped {
            Checked::default()
        } else {
            self.filter.check(&asked)
        };
        let answer = result.answer.take();
        self.blocked.store(answer.is_some(), Ordering::Relaxed);
        *checked = Some((upstream, skipped, result));
        answer
    }

    fn blocked(&self) -> bool {
        self.blocked.load(Ordering::Relaxed)
    }

    fn finish(self, response: Option<&mut Message>, error: Option<&str>) {
        let checked = self
            .checked
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (upstream, skipped, checked) =
            checked.unwrap_or_else(|| (String::new(), true, Checked::default()));
        let asked = Asked {
            message: self.message,
            metadata: self.metadata,
            upstream: &upstream,
            skipped,
        };
        let how = Answered {
            elapsed: self.started.elapsed(),
            cached: self.cached.load(Ordering::Relaxed),
            error,
        };
        self.filter.answered(&asked, checked, response, &how);
    }
}

/// One query's walk through the rules: what the evaluations asked and what the race rules wait
/// for.
struct Walk {
    index: usize,
    logged: Option<usize>,
    effective: QueryOptions,
    anonymous: Option<usize>,
    named_futures: HashMap<String, usize>,
    named: HashMap<String, Option<Message>>,
    named_servers: HashMap<String, Server>,
    futures: Vec<Evaluation>,
    armed: Vec<Armed>,
    terminal: Option<(usize, usize)>,
    /// The fakeip server a `fakeip` label on the way named.
    fake: Option<Server>,
    done: mpsc::UnboundedReceiver<(usize, Result<Message, String>)>,
    report: mpsc::UnboundedSender<(usize, Result<Message, String>)>,
}

/// An evaluation under way, or its result.
struct Evaluation {
    tag: String,
    terminal: bool,
    server: Server,
    abort: AbortHandle,
    result: Option<Result<Message, String>>,
    settled: bool,
}

impl Evaluation {
    fn resolved(&self) -> bool {
        self.result.is_some()
    }

    fn view(&self) -> Option<&Message> {
        self.result.as_ref()?.as_ref().ok()
    }
}

/// A race rule waiting for answers before it is matched.
struct Armed {
    index: usize,
    futures: Vec<usize>,
    anonymous: Option<usize>,
    binds_anonymous: bool,
    options: QueryOptions,
}

/// Where a walk stopped before deciding.
enum Suspension {
    Await(usize),
    Drain,
    Pending(Pending),
}

/// The final exchange a walk decided on: with a server, or the answer of a speculative one.
struct Pending {
    server: Server,
    /// The rule that picked the server.
    rule: Option<usize>,
    options: QueryOptions,
    future: Option<usize>,
}

/// How a question reads in sing-box's logs: `www.example.com. IN A`.
pub fn format_question(question: &Question) -> String {
    let class = if question.qclass == 1 {
        "IN".to_string()
    } else {
        format!("CLASS{}", question.qclass)
    };
    format!(
        "{} {class} {}",
        question.name,
        ours_api::options::DNSQueryType(question.qtype)
    )
}

fn is_address_query(message: &Message) -> bool {
    message
        .questions
        .iter()
        .any(|question| matches!(question.qtype, TYPE_A | TYPE_AAAA | TYPE_HTTPS))
}

fn refused(message: &Message) -> Message {
    let mut response = Message {
        id: message.id,
        questions: message.questions.iter().take(1).cloned().collect(),
        ..Message::default()
    };
    response.set_response(true);
    response.set_rcode(RCODE_REFUSED);
    response
}

fn prefix(id: usize) -> String {
    if id == 0 {
        String::new()
    } else {
        format!("[{id}] ")
    }
}

impl Walk {
    fn new(options: QueryOptions) -> Walk {
        let (report, done) = mpsc::unbounded_channel();
        Walk {
            index: 0,
            logged: None,
            effective: options,
            anonymous: None,
            named_futures: HashMap::new(),
            named: HashMap::new(),
            named_servers: HashMap::new(),
            futures: Vec::new(),
            armed: Vec::new(),
            terminal: None,
            fake: None,
            done,
            report,
        }
    }

    /// Takes in the evaluations that finished meanwhile.
    fn collect(&mut self) {
        while let Ok((index, result)) = self.done.try_recv() {
            self.futures[index].result = Some(result);
        }
    }

    /// Waits for the next evaluation to finish.
    async fn wake(&mut self) {
        if let Some((index, result)) = self.done.recv().await {
            self.futures[index].result = Some(result);
        }
    }

    fn resolved(&mut self, future: usize) -> bool {
        self.collect();
        self.futures[future].resolved()
    }

    fn anonymous_view(&self) -> Option<&Message> {
        self.futures[self.anonymous?].view()
    }

    fn cancel(&self) {
        for future in &self.futures {
            future.abort.abort();
        }
    }
}

impl Router {
    pub fn new(
        servers: HashMap<String, Server>,
        default: Server,
        client: Arc<Client>,
        rules: Arc<dyn Rules>,
        strategy: DomainStrategy,
        reverse_mapping: bool,
        skip: SkipFilter,
    ) -> Router {
        let reverse = reverse_mapping.then(|| {
            Mutex::new(ReverseMapping {
                entries: HashMap::new(),
            })
        });
        let mode = Mode {
            legacy: false,
            warnings: Vec::new(),
            legacy_address_filter: false,
            legacy_strategy: false,
        };
        Router {
            servers,
            default,
            client,
            rules,
            mode: Mutex::new(mode),
            strategy,
            reverse,
            real: RwLock::new(None),
            filter: RwLock::new(None),
            skip,
        }
    }

    /// Has client queries pass `filter` from now on.
    pub fn set_filter(&self, filter: Option<Arc<dyn Filter>>) {
        *self
            .filter
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = filter;
    }

    pub fn filter(&self) -> Option<Arc<dyn Filter>> {
        self.filter
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Picks the mode once the rule-sets are loaded, warning of what is deprecated.
    pub fn start(&self) -> Result<(), String> {
        let mode = self.rules.mode()?;
        for warning in &mode.warnings {
            warn!("{warning}");
        }
        if mode.legacy && mode.legacy_address_filter {
            warn!("{LEGACY_ADDRESS_FILTER}");
        }
        if mode.legacy && mode.legacy_strategy {
            warn!("{LEGACY_RULE_STRATEGY}");
        }
        *self
            .mode
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = mode;
        Ok(())
    }

    fn legacy(&self) -> bool {
        self.mode
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .legacy
    }

    pub fn rules(&self) -> &Arc<dyn Rules> {
        &self.rules
    }

    pub fn client(&self) -> &Arc<Client> {
        &self.client
    }

    pub fn server(&self, tag: &str) -> Option<&Server> {
        self.servers.get(tag)
    }

    pub fn default_server(&self) -> &Server {
        &self.default
    }

    pub fn fake_ip(&self) -> Option<&FakeIp> {
        self.servers
            .values()
            .find_map(|server| server.transport.fake_ip().map(|store| &**store))
    }

    /// What a destination address stands for: the domain of a fake one.
    pub fn fake_ip_lookup(&self, ip: IpAddr) -> Lookup {
        self.fake_ip()
            .map_or(Lookup::Real, |fake_ip| fake_ip.lookup(ip))
    }

    pub fn hold_fake_ip(&self, ip: IpAddr) -> Option<crate::fakeip::Hold> {
        self.servers
            .values()
            .find_map(|server| server.transport.fake_ip())?
            .hold(ip)
    }

    pub fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        self.reverse
            .as_ref()?
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(ip)
    }

    fn finalize(&self, mut options: QueryOptions) -> QueryOptions {
        if options.strategy == DomainStrategy::AsIs {
            options.strategy = self.strategy;
        }
        options
    }

    fn launch(
        &self,
        walk: &mut Walk,
        tag: &str,
        server: &Server,
        message: &Message,
        options: QueryOptions,
    ) -> usize {
        let index = walk.futures.len();
        let (client, task_server, message, options) = (
            Arc::clone(&self.client),
            server.clone(),
            message.clone(),
            self.finalize(options),
        );
        let report = walk.report.clone();
        let task = ours_api::task::spawn(async move {
            let result = client
                .exchange(0, &task_server, &message, &options, None)
                .await
                .map_err(|error| error.to_string());
            let _ = report.send((index, result));
        });
        walk.futures.push(Evaluation {
            tag: tag.to_string(),
            terminal: false,
            server: server.clone(),
            abort: task.abort_handle(),
            result: None,
            settled: false,
        });
        index
    }

    fn settle(&self, id: usize, message: &Message, walk: &mut Walk) {
        walk.collect();
        for index in 0..walk.futures.len() {
            let future = &mut walk.futures[index];
            if future.settled || !future.resolved() {
                continue;
            }
            future.settled = true;
            if let (Some(Err(error)), false) = (&future.result, future.terminal) {
                error!(
                    "{}exchange failed for {}: {error}",
                    prefix(id),
                    format_question(&message.questions[0])
                );
            }
            if future.tag.is_empty() {
                continue;
            }
            let (tag, view, server) = (
                future.tag.clone(),
                future.view().cloned(),
                future.server.clone(),
            );
            walk.named.insert(tag.clone(), view);
            walk.named_servers.insert(tag, server);
        }
    }

    fn log_match(&self, id: usize, index: usize) {
        let rule = self.rules.rule(index);
        match rule.description.as_str() {
            "" => debug!("{}match[{index}] => {}", prefix(id), rule.action),
            description => debug!(
                "{}match[{index}] {description} => {}",
                prefix(id),
                rule.action
            ),
        }
    }

    /// The server a route action names; `None` with whether it was skipped as a fake server
    /// where fake answers are not allowed, else missing.
    fn route_server(&self, server: &str, allow_fake_ip: bool) -> Result<Server, bool> {
        let found = self.servers.get(server).ok_or(false)?;
        if found.transport.fake_ip().is_some() && !allow_fake_ip {
            return Err(true);
        }
        Ok(found.clone())
    }

    fn walk(
        &self,
        id: usize,
        query: &Query<'_>,
        message: &Message,
        walk: &mut Walk,
        allow_fake_ip: bool,
    ) -> Result<Outcome, Suspension> {
        while walk.index < self.rules.len() {
            let index = walk.index;
            let rule = self.rules.rule(index);
            let bindings = !rule.response_tags.is_empty() || rule.response_anonymous;
            if bindings {
                self.settle(id, message, walk);
                if rule.race {
                    let mut pending = Vec::new();
                    for tag in &rule.response_tags {
                        if let Some(&future) = walk.named_futures.get(tag)
                            && !walk.resolved(future)
                        {
                            pending.push(future);
                        }
                    }
                    let anonymous = if rule.response_anonymous {
                        walk.anonymous
                    } else {
                        None
                    };
                    if let Some(future) = anonymous.filter(|&future| !walk.resolved(future)) {
                        pending.push(future);
                    }
                    if !pending.is_empty() {
                        debug!(
                            "{}armed[{index}] {} => {}",
                            prefix(id),
                            rule.description,
                            rule.action
                        );
                    }
                    let empty = pending.is_empty();
                    walk.armed.push(Armed {
                        index,
                        futures: pending,
                        anonymous,
                        binds_anonymous: rule.response_anonymous,
                        options: walk.effective.clone(),
                    });
                    if empty
                        && let Some(decided) = self.sweep(id, query, message, walk, allow_fake_ip)
                    {
                        return match decided {
                            Ok(outcome) => Ok(outcome),
                            Err(pending) => {
                                walk.armed.clear();
                                Err(Suspension::Pending(pending))
                            }
                        };
                    }
                    walk.index += 1;
                    continue;
                }
                let mut waiting = None;
                for tag in &rule.response_tags {
                    if let Some(&future) = walk.named_futures.get(tag)
                        && !walk.resolved(future)
                    {
                        waiting = Some(future);
                        break;
                    }
                }
                if waiting.is_none() && rule.response_anonymous {
                    waiting = walk.anonymous.filter(|&future| !walk.resolved(future));
                }
                if let Some(future) = waiting {
                    return Err(Suspension::Await(future));
                }
            }
            walk.collect();
            let responses = Responses {
                anonymous: walk.anonymous_view(),
                named: Some(&walk.named),
            };
            if !self.rules.matches(index, query, responses, None) {
                walk.index += 1;
                continue;
            }
            if walk.logged != Some(index) {
                walk.logged = Some(index);
                self.log_match(id, index);
            }
            match &rule.action {
                Action::RouteOptions(options) => options.apply(&mut walk.effective, false),
                Action::FakeIp { server } => {
                    if allow_fake_ip {
                        match self
                            .servers
                            .get(server)
                            .filter(|found| found.transport.fake_ip().is_some())
                        {
                            Some(found) => walk.fake = Some(found.clone()),
                            None => error!("{}fakeip server not found: {server}", prefix(id)),
                        }
                    }
                }
                Action::Evaluate {
                    server,
                    tag,
                    speculative,
                    options,
                } => {
                    let Some(server) = self.servers.get(server).cloned() else {
                        error!("{}transport not found: {server}", prefix(id));
                        if tag.is_empty() {
                            walk.anonymous = None;
                        }
                        walk.index += 1;
                        continue;
                    };
                    if !speculative && !walk.armed.is_empty() {
                        return Err(Suspension::Drain);
                    }
                    let mut query_options = walk.effective.clone();
                    options.apply(&mut query_options, false);
                    let future = self.launch(walk, tag, &server, message, query_options);
                    if tag.is_empty() {
                        walk.anonymous = Some(future);
                    } else {
                        walk.named_futures.insert(tag.clone(), future);
                    }
                }
                Action::Respond => {
                    if !walk.armed.is_empty() {
                        return Err(Suspension::Drain);
                    }
                    if let Some(tag) = &rule.response_tag {
                        return Ok(match walk.named.get(tag).cloned().flatten() {
                            Some(response) => {
                                Outcome::Response(response, walk.named_servers.get(tag).cloned())
                            }
                            None => Outcome::Failed(RESPOND_MISSING.to_string()),
                        });
                    }
                    if !bindings
                        && let Some(future) =
                            walk.anonymous.filter(|&future| !walk.resolved(future))
                    {
                        return Err(Suspension::Await(future));
                    }
                    return Ok(match walk.anonymous_view().cloned() {
                        Some(response) => Outcome::Response(
                            response,
                            walk.anonymous
                                .map(|future| walk.futures[future].server.clone()),
                        ),
                        None => Outcome::Failed(RESPOND_MISSING.to_string()),
                    });
                }
                Action::Route {
                    server,
                    speculative,
                    options,
                } => {
                    let server = match self.route_server(server, allow_fake_ip) {
                        Ok(server) => server,
                        Err(skipped) => {
                            if !skipped {
                                error!("{}transport not found: {server}", prefix(id));
                            }
                            walk.index += 1;
                            continue;
                        }
                    };
                    let mut query_options = walk.effective.clone();
                    options.apply(&mut query_options, false);
                    if server.transport.fake_ip().is_some() {
                        query_options.disable_cache = true;
                    }
                    if !walk.armed.is_empty() {
                        if *speculative && walk.terminal.is_none() {
                            let future = self.launch(walk, "", &server, message, query_options);
                            walk.futures[future].terminal = true;
                            walk.terminal = Some((future, index));
                        }
                        return Err(Suspension::Drain);
                    }
                    if let Some((future, _)) =
                        walk.terminal.filter(|&(_, terminal)| terminal == index)
                    {
                        return Err(Suspension::Pending(Pending {
                            server: walk.futures[future].server.clone(),
                            rule: Some(index),
                            options: query_options,
                            future: Some(future),
                        }));
                    }
                    return Err(Suspension::Pending(Pending {
                        server,
                        rule: Some(index),
                        options: query_options,
                        future: None,
                    }));
                }
                Action::Reject { drop } => {
                    if !walk.armed.is_empty() {
                        return Err(Suspension::Drain);
                    }
                    return Ok(Outcome::Rejected {
                        drop: *drop,
                        response: (!drop).then(|| refused(message)),
                    });
                }
                Action::Predefined {
                    rcode,
                    answer,
                    ns,
                    extra,
                } => {
                    if !walk.armed.is_empty() {
                        return Err(Suspension::Drain);
                    }
                    return Ok(Outcome::Response(
                        Action::predefined(*rcode, answer, ns, extra, message),
                        None,
                    ));
                }
            }
            walk.index += 1;
        }
        if !walk.armed.is_empty() {
            return Err(Suspension::Drain);
        }
        Err(Suspension::Pending(Pending {
            server: self.default.clone(),
            rule: None,
            options: walk.effective.clone(),
            future: None,
        }))
    }

    /// Matches the race rules whose answers are all in, in order; the first that decides
    /// commits the walk: `Ok` with its outcome, `Err` with the exchange still to make.
    fn sweep(
        &self,
        id: usize,
        query: &Query<'_>,
        message: &Message,
        walk: &mut Walk,
        allow_fake_ip: bool,
    ) -> Option<Result<Outcome, Pending>> {
        walk.collect();
        let mut position = 0;
        while position < walk.armed.len() {
            if !walk.armed[position]
                .futures
                .iter()
                .all(|&future| walk.futures[future].resolved())
            {
                position += 1;
                continue;
            }
            let armed = walk.armed.remove(position);
            let anonymous = if armed.binds_anonymous {
                armed
                    .anonymous
                    .and_then(|future| walk.futures[future].view())
            } else {
                walk.anonymous_view()
            };
            let responses = Responses {
                anonymous,
                named: Some(&walk.named),
            };
            if !self.rules.matches(armed.index, query, responses, None) {
                continue;
            }
            self.log_match(id, armed.index);
            let rule = self.rules.rule(armed.index);
            match &rule.action {
                Action::Respond => {
                    let (response, server) = if let Some(tag) = &rule.response_tag {
                        (
                            walk.named.get(tag).cloned().flatten(),
                            walk.named_servers.get(tag).cloned(),
                        )
                    } else if let Some(future) = armed.anonymous {
                        (
                            walk.futures[future].view().cloned(),
                            Some(walk.futures[future].server.clone()),
                        )
                    } else if let Some(future) = walk.anonymous {
                        (
                            walk.futures[future].view().cloned(),
                            Some(walk.futures[future].server.clone()),
                        )
                    } else {
                        (None, None)
                    };
                    return Some(Ok(match response {
                        Some(response) => Outcome::Response(response, server),
                        None => Outcome::Failed(RESPOND_MISSING.to_string()),
                    }));
                }
                Action::Route {
                    server, options, ..
                } => {
                    let server = match self.route_server(server, allow_fake_ip) {
                        Ok(server) => server,
                        Err(skipped) => {
                            if !skipped {
                                error!("{}transport not found: {server}", prefix(id));
                            }
                            continue;
                        }
                    };
                    let mut query_options = armed.options.clone();
                    options.apply(&mut query_options, false);
                    if server.transport.fake_ip().is_some() {
                        query_options.disable_cache = true;
                    }
                    return Some(Err(Pending {
                        server,
                        rule: Some(armed.index),
                        options: query_options,
                        future: None,
                    }));
                }
                Action::Reject { drop } => {
                    return Some(Ok(Outcome::Rejected {
                        drop: *drop,
                        response: (!drop).then(|| refused(message)),
                    }));
                }
                Action::Predefined {
                    rcode,
                    answer,
                    ns,
                    extra,
                } => {
                    return Some(Ok(Outcome::Response(
                        Action::predefined(*rcode, answer, ns, extra, message),
                        None,
                    )));
                }
                Action::RouteOptions(_) | Action::Evaluate { .. } | Action::FakeIp { .. } => {}
            }
        }
        None
    }

    async fn finish(
        &self,
        id: usize,
        message: &Message,
        walk: &mut Walk,
        pending: Pending,
        gate: Option<&Gate<'_>>,
    ) -> Outcome {
        for (index, future) in walk.futures.iter().enumerate() {
            if pending.future != Some(index) {
                future.abort.abort();
            }
        }
        if let Some(future) = pending.future {
            while !walk.resolved(future) {
                walk.wake().await;
            }
            let evaluation = &walk.futures[future];
            return match &evaluation.result {
                Some(Ok(response)) => {
                    Outcome::Response(response.clone(), Some(evaluation.server.clone()))
                }
                Some(Err(error)) => Outcome::Failed(decided_by(pending.rule, error)),
                None => unreachable!("resolved"),
            };
        }
        if let Some(answer) =
            gate.and_then(|gate| gate.check(self, Some(&pending.server), pending.rule))
        {
            return Outcome::Response(answer, None);
        }
        let cached = gate.map(|gate| &gate.cached);
        match self
            .client
            .exchange_noting(
                id,
                &pending.server,
                message,
                &self.finalize(pending.options),
                None,
                cached,
            )
            .await
        {
            Ok(response) => Outcome::Response(response, Some(pending.server)),
            Err(error) => Outcome::Failed(decided_by(pending.rule, error)),
        }
    }

    /// Walks the rules for a query in the current mode and makes the exchange they decide on.
    pub async fn exchange_with_rules(
        &self,
        id: usize,
        query: &Query<'_>,
        message: &Message,
        options: QueryOptions,
        allow_fake_ip: bool,
    ) -> Outcome {
        self.exchange_past(id, query, message, options, allow_fake_ip, None)
            .await
    }

    /// [`Router::exchange_with_rules`] with a client's query passing the filter.
    async fn exchange_past(
        &self,
        id: usize,
        query: &Query<'_>,
        message: &Message,
        options: QueryOptions,
        allow_fake_ip: bool,
        gate: Option<&Gate<'_>>,
    ) -> Outcome {
        let mut walk = Walk::new(options);
        let mut suspension = match self.walk(id, query, message, &mut walk, allow_fake_ip) {
            Ok(outcome) => {
                walk.cancel();
                return outcome;
            }
            Err(suspension) => suspension,
        };
        let outcome = loop {
            self.settle(id, message, &mut walk);
            if let Some(decided) = self.sweep(id, query, message, &mut walk, allow_fake_ip) {
                break match decided {
                    Ok(outcome) => outcome,
                    Err(pending) => self.finish(id, message, &mut walk, pending, gate).await,
                };
            }
            match suspension {
                Suspension::Pending(pending) => {
                    break self.finish(id, message, &mut walk, pending, gate).await;
                }
                Suspension::Await(future) if !walk.resolved(future) => {
                    walk.wake().await;
                    continue;
                }
                Suspension::Drain if !walk.armed.is_empty() => {
                    walk.wake().await;
                    continue;
                }
                _ => {}
            }
            suspension = match self.walk(id, query, message, &mut walk, allow_fake_ip) {
                Ok(outcome) => break outcome,
                Err(next) => next,
            };
        };
        walk.cancel();
        match (walk.fake, outcome) {
            (Some(fake), Outcome::Response(response, server))
                if !gate.is_some_and(Gate::blocked) =>
            {
                match self.real_answer(query, message, &response) {
                    Some(outcome) => outcome.unwrap_or(Outcome::Response(response, server)),
                    None => {
                        let rewrite_ttl = walk.effective.rewrite_ttl;
                        self.label_fake_ip(id, &fake, message, response, rewrite_ttl)
                            .await
                    }
                }
            }
            (_, outcome) => outcome,
        }
    }

    pub fn set_real_answers(&self, answers: Option<Arc<dyn RealAnswers>>) {
        *self
            .real
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = answers;
    }

    /// What a query labeled `fakeip` gets instead of fake addresses, when `auto_nft` says: a
    /// rejection, or `Some(None)` for the real answer, its TTL cut so a changed capture set
    /// reaches clients soon. `None` leaves the label to work.
    fn real_answer(
        &self,
        query: &Query<'_>,
        message: &Message,
        response: &Message,
    ) -> Option<Option<Outcome>> {
        let real = self
            .real
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()?;
        let source = query.metadata.map(|metadata| metadata.source.ip());
        match real.domain(&query.domain, source) {
            RealAnswer::Refuse => Some(Some(Outcome::Rejected {
                drop: false,
                response: Some(refused(message)),
            })),
            RealAnswer::Drop => Some(Some(Outcome::Rejected {
                drop: true,
                response: None,
            })),
            RealAnswer::Fake => None,
            RealAnswer::Real => {
                if !matches!(query.query_type, TYPE_A | TYPE_AAAA) {
                    return None;
                }
                if !response
                    .addresses()
                    .into_iter()
                    .all(|address| real.address(&query.domain, address, source))
                {
                    return None;
                }
                let mut response = response.clone();
                for record in response
                    .answers
                    .iter_mut()
                    .chain(&mut response.authorities)
                    .chain(&mut response.additionals)
                {
                    record.ttl = record.ttl.min(REAL_TTL_MAX);
                }
                Some(Some(Outcome::Response(response, None)))
            }
        }
    }

    /// The answer to a query labeled `fakeip`: addresses from the pool, HTTPS and SVCB without
    /// their address hints so those do not bypass it, anything else as resolved. A name that does not
    /// exist, or has no address of the asked family, is answered as resolved.
    async fn label_fake_ip(
        &self,
        id: usize,
        fake: &Server,
        query: &Message,
        response: Message,
        rewrite_ttl: Option<u32>,
    ) -> Outcome {
        let qtype = query.questions[0].qtype;
        match qtype {
            TYPE_HTTPS | TYPE_SVCB => {
                Outcome::Response(crate::client::without_address_hints(response), None)
            }
            TYPE_A | TYPE_AAAA => {
                let has_address = response.rcode() == RCODE_SUCCESS
                    && response
                        .addresses()
                        .iter()
                        .any(|address| address.is_ipv4() == (qtype == TYPE_A));
                if !has_address {
                    return Outcome::Response(response, None);
                }
                // A pool address keeps the TTL the rules asked for, as a real one does.
                let options = QueryOptions {
                    disable_cache: true,
                    rewrite_ttl,
                    ..QueryOptions::default()
                };
                match self
                    .client
                    .exchange(id, fake, query, &self.finalize(options), None)
                    .await
                {
                    Ok(fake_response) => Outcome::Response(fake_response, Some(fake.clone())),
                    Err(error) => Outcome::Failed(error.to_string()),
                }
            }
            _ => Outcome::Response(response, None),
        }
    }

    /// The query a message is matched by, with the connection it came with.
    fn query_of<'a>(message: &Message, metadata: Option<&'a Metadata>) -> Query<'a> {
        let question = &message.questions[0];
        let ip_version = match question.qtype {
            TYPE_A => 4,
            TYPE_AAAA => 6,
            _ => metadata.map_or(0, connection_ip_version),
        };
        Query {
            metadata,
            domain: question.name.domain(),
            query_type: question.qtype,
            ip_version,
            client_subnet: Subnet::of(message),
            dnssec: message.edns().is_some_and(|opt| opt.dnssec_ok()),
            outbound: None,
        }
    }

    /// Answers a query as the rules say; `Ok(None)` when it is to be dropped. `id` ties log
    /// lines to the connection it came with.
    pub async fn exchange(
        &self,
        id: usize,
        message: &Message,
        metadata: Option<&Metadata>,
    ) -> Result<Option<Message>, String> {
        if message.questions.len() != 1 {
            warn!(
                "{}bad question size: {}",
                prefix(id),
                message.questions.len()
            );
            let mut response = Message {
                id: message.id,
                questions: message.questions.clone(),
                ..Message::default()
            };
            response.set_response(true);
            response.set_rcode(RCODE_FORMAT_ERROR);
            return Ok(Some(response));
        }
        let question = &message.questions[0];
        if question.qtype == TYPE_SVCB
            && question
                .name
                .labels()
                .next()
                .is_some_and(|label| label.eq_ignore_ascii_case(b"_dns"))
        {
            debug!(
                "{}rejected resolver discovery query {}",
                prefix(id),
                format_question(question)
            );
            let mut response = Message {
                id: message.id,
                questions: message.questions.clone(),
                ..Message::default()
            };
            response.set_response(true);
            response.set_recursion_desired(message.recursion_desired());
            response.set_recursion_available(true);
            return Ok(Some(response));
        }
        if let Some(response) = self
            .fake_ip()
            .and_then(|fake_ip| fake_ip.answer_ptr(message))
        {
            debug!(
                "{}answered reverse query of a fake address {}",
                prefix(id),
                format_question(question)
            );
            return Ok(Some(response));
        }
        debug!("{}exchange {}", prefix(id), format_question(question));
        let query = Router::query_of(message, metadata);
        let gate = self.filter().map(|filter| Gate {
            filter,
            message,
            metadata,
            started: Instant::now(),
            cached: AtomicBool::new(false),
            blocked: AtomicBool::new(false),
            checked: Mutex::new(None),
        });
        let answered = if self.legacy() {
            self.exchange_legacy(id, &query, message).await
        } else {
            match self
                .exchange_past(
                    id,
                    &query,
                    message,
                    QueryOptions::default(),
                    true,
                    gate.as_ref(),
                )
                .await
            {
                Outcome::Response(response, server) => Ok(Some((response, server))),
                Outcome::Rejected { drop: true, .. } => Ok(None),
                Outcome::Rejected { response, .. } => Ok(Some((response.expect("refused"), None))),
                Outcome::Failed(error) => Err(error),
            }
        };
        let Some(gate) = gate else {
            let answered = answered?;
            if let Some((response, server)) = &answered {
                self.record_reverse(response, server.as_ref());
            }
            return Ok(answered.map(|(response, _)| response));
        };
        match answered {
            Ok(Some((mut response, mut server))) => {
                // An answer the rules got without an upstream asked in their place.
                if server.is_some()
                    && let Some(answer) = gate.check(self, server.as_ref(), None)
                {
                    response = answer;
                    server = None;
                }
                let blocked = gate.blocked();
                gate.finish(Some(&mut response), None);
                if !blocked {
                    self.record_reverse(&response, server.as_ref());
                }
                Ok(Some(response))
            }
            Ok(None) => {
                gate.finish(None, None);
                Ok(None)
            }
            Err(error) => {
                gate.finish(None, Some(&error));
                Err(error)
            }
        }
    }

    fn record_reverse(&self, response: &Message, server: Option<&Server>) {
        let Some(reverse) = &self.reverse else { return };
        if server.is_some_and(|server| server.transport.fake_ip().is_some()) {
            return;
        }
        let mut reverse = reverse
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for record in &response.answers {
            if let Some(address) = record.address() {
                reverse.add(address, record.name.domain(), record.ttl);
            }
        }
    }

    /// Legacy mode: the server of the next rule that pre-matches after `after`, or the default
    /// one; with the rule. A rule that answers itself comes without a server.
    fn match_legacy(
        &self,
        id: usize,
        query: &Query<'_>,
        allow_fake_ip: bool,
        after: Option<usize>,
        address_query: bool,
        options: &mut QueryOptions,
    ) -> (Option<Server>, Option<usize>) {
        let start = after.map_or(0, |index| index + 1);
        for index in start..self.rules.len() {
            if self.rules.with_address_limit(index) && !address_query {
                continue;
            }
            if !self.rules.pre_match(index, query, None) {
                continue;
            }
            self.log_match(id, index);
            match &self.rules.rule(index).action {
                Action::Route {
                    server,
                    options: route,
                    ..
                } => {
                    let Some(server) = self.servers.get(server) else {
                        error!("{}transport not found: {server}", prefix(id));
                        continue;
                    };
                    let fake = server.transport.fake_ip().is_some();
                    if fake && !allow_fake_ip {
                        continue;
                    }
                    route.apply(options, true);
                    if fake {
                        options.disable_cache = true;
                    }
                    return (Some(server.clone()), Some(index));
                }
                Action::RouteOptions(route) => route.apply(options, true),
                Action::Reject { .. } | Action::Predefined { .. } => return (None, Some(index)),
                Action::Evaluate { .. } | Action::Respond | Action::FakeIp { .. } => {}
            }
        }
        (Some(self.default.clone()), None)
    }

    fn address_checker(&self, query: &Query<'_>, rule: Option<usize>) -> Option<Checker> {
        let index = rule.filter(|&index| self.rules.with_address_limit(index))?;
        let rules = Arc::clone(&self.rules);
        let metadata = query.metadata.cloned();
        let owned = (
            query.domain.clone(),
            query.query_type,
            query.ip_version,
            query.client_subnet,
            query.dnssec,
            query.outbound.map(str::to_string),
        );
        Some(Arc::new(move |response: &Message| {
            let query = Query {
                metadata: metadata.as_ref(),
                domain: owned.0.clone(),
                query_type: owned.1,
                ip_version: owned.2,
                client_subnet: owned.3,
                dnssec: owned.4,
                outbound: owned.5.as_deref(),
            };
            rules.match_address_limit(index, &query, response)
        }))
    }

    async fn exchange_legacy(
        &self,
        id: usize,
        query: &Query<'_>,
        message: &Message,
    ) -> Result<Option<(Message, Option<Server>)>, String> {
        let mut after = None;
        loop {
            let mut options = QueryOptions::default();
            let (server, rule) = self.match_legacy(
                id,
                query,
                true,
                after,
                is_address_query(message),
                &mut options,
            );
            after = rule;
            if let Some(index) = rule {
                match &self.rules.rule(index).action {
                    Action::Reject { drop: true } => return Ok(None),
                    Action::Reject { drop: false } => return Ok(Some((refused(message), None))),
                    Action::Predefined {
                        rcode,
                        answer,
                        ns,
                        extra,
                    } => {
                        return Ok(Some((
                            Action::predefined(*rcode, answer, ns, extra, message),
                            None,
                        )));
                    }
                    _ => {}
                }
            }
            let server = server.expect("a rule without an answer of its own has a server");
            let checker = self.address_checker(query, rule);
            let limited = checker.is_some();
            let question = format_question(&message.questions[0]);
            match self
                .client
                .exchange(id, &server, message, &self.finalize(options), checker)
                .await
            {
                Ok(response) => return Ok(Some((response, Some(server)))),
                Err(Error::Rejected { cached }) => {
                    debug!(
                        "{}response rejected for {question}{}",
                        prefix(id),
                        if cached { " (cached)" } else { "" }
                    );
                    if limited {
                        continue;
                    }
                    return Err(Error::Rejected { cached }.to_string());
                }
                Err(error) => {
                    error!("{}exchange failed for {question}: {error}", prefix(id));
                    return Err(error.to_string());
                }
            }
        }
    }

    /// Looks up a domain's addresses as the rules say, or by `options.server` alone.
    pub async fn lookup(
        &self,
        id: usize,
        domain: &str,
        metadata: Option<&Metadata>,
        outbound: Option<&str>,
        options: &LookupOptions,
    ) -> Result<Vec<IpAddr>, String> {
        debug!("{}lookup domain {domain}", prefix(id));
        let domain = domain.trim_end_matches('.');
        let query = Query {
            metadata,
            domain: domain.to_string(),
            query_type: 0,
            ip_version: 0,
            client_subnet: None,
            dnssec: false,
            outbound,
        };
        let result = match &options.server {
            Some(tag) => match self.servers.get(tag) {
                Some(server) => {
                    let query_options = self.finalize(options.query.clone());
                    self.client
                        .lookup(id, server, domain, &query_options, None)
                        .await
                        .map_err(|error| {
                            if server.tag() == self.default.tag() {
                                decided_by(None, error)
                            } else if let Some(outbound) = outbound {
                                format!("dns resolver of {outbound}: {error}")
                            } else {
                                format!("dns resolver: {error}")
                            }
                        })
                }
                None => Err(format!("DNS server not found: {tag}")),
            },
            None if self.legacy() => self.lookup_legacy(id, &query, domain, &options.query).await,
            None => {
                self.lookup_with_rules(id, &query, domain, &options.query)
                    .await
            }
        };
        match result {
            Ok(addresses) if addresses.is_empty() => {
                // The caller says why its connection failed; one line is enough.
                debug!("{}lookup failed for {domain}: empty result", prefix(id));
                Err(format!("lookup {domain}: empty result"))
            }
            Ok(addresses) => {
                let joined: Vec<String> = addresses.iter().map(ToString::to_string).collect();
                info!(
                    "{}lookup succeed for {domain}: {}",
                    prefix(id),
                    joined.join(" ")
                );
                Ok(addresses)
            }
            Err(error) => {
                if error == "rejected" {
                    debug!("{}lookup rejected for {domain}", prefix(id));
                } else if error.starts_with("response rejected") {
                    debug!("{}response rejected for {domain}", prefix(id));
                } else {
                    debug!("{}lookup failed for {domain}: {error}", prefix(id));
                }
                Err(format!("lookup {domain}: {error}"))
            }
        }
    }

    async fn lookup_with_rules(
        &self,
        id: usize,
        query: &Query<'_>,
        domain: &str,
        options: &QueryOptions,
    ) -> Result<Vec<IpAddr>, String> {
        let strategy = if options.strategy != DomainStrategy::AsIs {
            options.strategy
        } else {
            self.strategy
        };
        let options = QueryOptions {
            strategy,
            ..options.clone()
        };
        let one = |qtype| self.lookup_type(id, query, domain, qtype, &options);
        match strategy {
            DomainStrategy::IPv4Only => one(TYPE_A).await,
            DomainStrategy::IPv6Only => one(TYPE_AAAA).await,
            _ => {
                let (v4, v6) = tokio::join!(one(TYPE_A), one(TYPE_AAAA));
                join_families(
                    v4.map_err(Error::Failed),
                    v6.map_err(Error::Failed),
                    strategy,
                )
                .map_err(|error| error.to_string())
            }
        }
    }

    async fn lookup_type(
        &self,
        id: usize,
        query: &Query<'_>,
        domain: &str,
        qtype: u16,
        options: &QueryOptions,
    ) -> Result<Vec<IpAddr>, String> {
        let name = Name::parse(domain).map_err(|error| error.0)?;
        let message = Message::query(Question::new(name, qtype));
        let query = Query {
            query_type: qtype,
            ip_version: if qtype == TYPE_A { 4 } else { 6 },
            ..query.clone()
        };
        match self
            .exchange_with_rules(id, &query, &message, options.clone(), false)
            .await
        {
            Outcome::Rejected { .. } => Err("rejected".to_string()),
            Outcome::Failed(error) => Err(error),
            Outcome::Response(response, _) if response.rcode() != RCODE_SUCCESS => {
                Err(crate::client::rcode_name(response.rcode()))
            }
            Outcome::Response(response, _) => Ok(response
                .addresses()
                .into_iter()
                .filter(|address| {
                    if qtype == TYPE_A {
                        address.is_ipv4()
                    } else {
                        address.is_ipv6()
                    }
                })
                .collect()),
        }
    }

    async fn lookup_legacy(
        &self,
        id: usize,
        query: &Query<'_>,
        domain: &str,
        options: &QueryOptions,
    ) -> Result<Vec<IpAddr>, String> {
        let mut after = None;
        loop {
            let mut query_options = options.clone();
            let (server, rule) =
                self.match_legacy(id, query, false, after, true, &mut query_options);
            after = rule;
            if let Some(index) = rule {
                match &self.rules.rule(index).action {
                    Action::Reject { .. } => return Err("rejected".to_string()),
                    Action::Predefined { rcode, answer, .. } => {
                        if *rcode != RCODE_SUCCESS {
                            return Err(crate::client::rcode_name(*rcode));
                        }
                        return Ok(answer
                            .iter()
                            .filter_map(crate::message::Record::address)
                            .collect());
                    }
                    _ => {}
                }
            }
            let server = server.expect("a rule without an answer of its own has a server");
            let checker = self.address_checker(query, rule);
            let limited = checker.is_some();
            let query_options = self.finalize(query_options);
            match self
                .client
                .lookup(id, &server, domain, &query_options, checker)
                .await
            {
                Ok(addresses) => return Ok(addresses),
                Err(error) if !limited => return Err(decided_by(rule, error)),
                Err(Error::Rejected { cached }) => {
                    debug!(
                        "{}response rejected for {domain}{}",
                        prefix(id),
                        if cached { " (cached)" } else { "" }
                    );
                }
                Err(error) => error!("{}lookup failed for {domain}: {error}", prefix(id)),
            }
        }
    }

    /// Walks the rules for a query without asking any server: rules that match on an answer are
    /// left undecided, and the walk goes on past them.
    pub fn explain(&self, query: &Query<'_>) -> Explained {
        let legacy = self.legacy();
        let mut steps = Vec::new();
        let decided = |steps: Vec<Step>, decision: String| Explained {
            legacy,
            steps,
            decision,
        };
        for index in 0..self.rules.len() {
            let rule = self.rules.rule(index);
            let mut why = String::new();
            let bindings = !rule.response_tags.is_empty() || rule.response_anonymous;
            let matched = if bindings && !legacy {
                None
            } else if legacy {
                Some(self.rules.pre_match(index, query, Some(&mut why)))
            } else {
                Some(
                    self.rules
                        .matches(index, query, Responses::default(), Some(&mut why)),
                )
            };
            if matched.is_none() {
                let answers: Vec<String> = rule
                    .response_tags
                    .iter()
                    .map(|tag| format!("evaluation `{tag}`"))
                    .chain(
                        rule.response_anonymous
                            .then(|| "the last evaluation".to_string()),
                    )
                    .collect();
                why = format!("depends on the answer of {}", answers.join(" and "));
            }
            steps.push(Step {
                index,
                rule: rule.description.clone(),
                action: rule.action.to_string(),
                matched,
                why,
            });
            if matched != Some(true) {
                continue;
            }
            let decision = match &rule.action {
                Action::RouteOptions(_) | Action::Evaluate { .. } | Action::FakeIp { .. } => {
                    continue;
                }
                Action::Respond => "respond with the answer of the last evaluation".to_string(),
                Action::Route { server, .. } => match self.servers.get(server) {
                    None => continue,
                    Some(found) if legacy && self.rules.with_address_limit(index) => {
                        format!(
                            "server {server} ({}), if its answer passes the rule's address conditions",
                            found.transport.kind()
                        )
                    }
                    Some(found) => format!("server {server} ({})", found.transport.kind()),
                },
                Action::Reject { drop: false } => "reject: refused".to_string(),
                Action::Reject { drop: true } => "reject: dropped".to_string(),
                action @ Action::Predefined { .. } => action.to_string(),
            };
            return decided(steps, decision);
        }
        let default = format!(
            "server {} ({}, dns.final: no rule decided)",
            self.default.tag(),
            self.default.transport.kind()
        );
        decided(steps, default)
    }
}

/// The IP version of where a connection goes, as sing-box sets `IPVersion` from it.
fn connection_ip_version(metadata: &Metadata) -> u8 {
    match metadata.inbound_destination() {
        ours_api::Destination::Socket(addr) if addr.is_ipv4() => 4,
        ours_api::Destination::Socket(_) => 6,
        ours_api::Destination::Domain(..) => 0,
    }
}
