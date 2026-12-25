//! The DNS router (`dns/router.go` in sing-box 1.14.4): walks the DNS rules to pick a server
//! for each query, asks it through the cache, and looks up addresses the same way.
//!
//! Rules are walked in one of two modes, picked from the rules and the rule-sets they refer to.
//! In the current one, the first rule that routes or rejects decides. The deprecated legacy mode
//! matches a rule without its address conditions, asks its server, and goes on to the next rule
//! when the answer fails them.

use ours_api::{lock, read, write};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use ours_api::Metadata;
use ours_api::dns::{Failure, RealAnswer, RealAnswers};
use ours_api::options::DomainStrategy;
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
    Action, LEGACY_ADDRESS_FILTER, LEGACY_RULE_STRATEGY, LookupOptions, Mode, Query, Rules,
};

/// The longest TTL of a real answer to a query labeled `fakeip`.
const REAL_TTL_MAX: u32 = 60;

/// One rule as an explanation saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub index: usize,
    pub rule: String,
    pub action: String,
    pub matched: bool,
    pub why: String,
}

/// Where a query would go, and which rules said so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explained {
    pub legacy: bool,
    pub steps: Vec<Step>,
    pub decision: String,
    /// The rule that decided; `None` for `dns.final`.
    pub rule: Option<usize>,
    /// The server that would be asked; `None` for a refused query.
    pub upstream: Option<String>,
    /// The rule or the upstream leaves the filter out.
    pub skip_adblock: bool,
}

/// How a walk through the rules ended.
#[derive(Debug)]
pub enum Outcome {
    Response(Message, Option<Server>),
    /// `reject`: refused, or dropped without an answer.
    Rejected {
        drop: bool,
        response: Option<Message>,
        /// The DNS rule that said so; `None` when the route rules did.
        rule: Option<usize>,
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

/// The failures told at `WARN` lately. A dead upstream fails every query, and the names are the
/// clients' to choose: the rest is told at `DEBUG`.
#[derive(Default)]
struct Told(VecDeque<(Instant, String, String)>);

impl Told {
    const EVERY: Duration = Duration::from_secs(60);
    const PER_UPSTREAM: usize = 10;
    const CAPACITY: usize = 256;

    /// Whether to tell that `upstream` failed `name`; it then counts as told.
    fn first(&mut self, name: &str, upstream: &str, now: Instant) -> bool {
        self.0
            .retain(|(at, ..)| now.duration_since(*at) < Self::EVERY);
        let of_upstream = || self.0.iter().filter(|(_, _, by)| by == upstream);
        if of_upstream().any(|(_, known, _)| known == name)
            || of_upstream().count() >= Self::PER_UPSTREAM
            || self.0.len() >= Self::CAPACITY
        {
            return false;
        }
        self.0
            .push_back((now, name.to_string(), upstream.to_string()));
        true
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
    told: Mutex<Told>,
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
        let mut checked = lock(&self.checked);
        if checked.is_some() {
            return None;
        }
        let upstream = server.map_or(String::new(), |server| server.tag().to_string());
        let skipped = server.is_none() || router.skips_filter(rule, &upstream);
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

/// How a client's query begins its line at the levels a person reads: `[7] dns: A example.com`.
fn client_query(id: usize, question: &Question) -> String {
    format!(
        "{}dns: {} {}",
        prefix(id),
        ours_api::options::DNSQueryType(question.qtype),
        question.name.domain()
    )
}

fn log_refused(id: usize, question: &Question, rule: usize, drop: bool) {
    let how = if drop { "dropped" } else { "refused" };
    info!("{}: {how} by dns.rules[{rule}]", client_query(id, question));
}

fn prefix(id: usize) -> String {
    if id == 0 {
        String::new()
    } else {
        format!("[{id}] ")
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
            told: Mutex::default(),
        }
    }

    /// Has client queries pass `filter` from now on.
    pub fn set_filter(&self, filter: Option<Arc<dyn Filter>>) {
        *write(&self.filter) = filter;
    }

    pub fn filter(&self) -> Option<Arc<dyn Filter>> {
        read(&self.filter).clone()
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
        *lock(&self.mode) = mode;
        Ok(())
    }

    fn legacy(&self) -> bool {
        lock(&self.mode).legacy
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
        lock(self.reverse.as_ref()?).get(ip)
    }

    /// Whether queries `rule` sends to `upstream` go past the filter.
    fn skips_filter(&self, rule: Option<usize>, upstream: &str) -> bool {
        self.skip.upstreams.iter().any(|tag| tag == upstream)
            || rule.is_some_and(|rule| self.skip.rules.contains(&rule))
    }

    fn finalize(&self, mut options: QueryOptions) -> QueryOptions {
        if options.strategy == DomainStrategy::AsIs {
            options.strategy = self.strategy;
        }
        options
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
        mut effective: QueryOptions,
        allow_fake_ip: bool,
        gate: Option<&Gate<'_>>,
    ) -> Outcome {
        let mut fake = None;
        let mut decided = None;
        for index in 0..self.rules.len() {
            if !self.rules.matches(index, query, None) {
                continue;
            }
            self.log_match(id, index);
            match &self.rules.rule(index).action {
                Action::RouteOptions(options) => options.apply(&mut effective, false),
                Action::FakeIp { server } => {
                    if allow_fake_ip {
                        match self
                            .servers
                            .get(server)
                            .filter(|found| found.transport.fake_ip().is_some())
                        {
                            Some(found) => fake = Some(found.clone()),
                            None => error!("{}fakeip server not found: {server}", prefix(id)),
                        }
                    }
                }
                Action::Route { server, options } => {
                    let server = match self.route_server(server, allow_fake_ip) {
                        Ok(server) => server,
                        Err(skipped) => {
                            if !skipped {
                                error!("{}transport not found: {server}", prefix(id));
                            }
                            continue;
                        }
                    };
                    let mut query_options = effective.clone();
                    options.apply(&mut query_options, false);
                    if server.transport.fake_ip().is_some() {
                        query_options.disable_cache = true;
                    }
                    decided = Some((server, Some(index), query_options));
                    break;
                }
                Action::Reject { drop } => {
                    return Outcome::Rejected {
                        drop: *drop,
                        response: (!drop).then(|| refused(message)),
                        rule: Some(index),
                    };
                }
            }
        }
        let (server, rule, options) =
            decided.unwrap_or_else(|| (self.default.clone(), None, effective.clone()));
        let outcome = match gate.and_then(|gate| gate.check(self, Some(&server), rule)) {
            Some(answer) => Outcome::Response(answer, None),
            None => match self
                .client
                .exchange_noting(
                    id,
                    &server,
                    message,
                    &self.finalize(options),
                    None,
                    gate.map(|gate| &gate.cached),
                )
                .await
            {
                Ok(response) => Outcome::Response(response, Some(server)),
                Err(error) => Outcome::Failed(decided_by(rule, error)),
            },
        };
        match (fake, outcome) {
            (Some(fake), Outcome::Response(response, server))
                if !gate.is_some_and(Gate::blocked) =>
            {
                match self.real_answer(query, message, &response) {
                    Some(outcome) => outcome.unwrap_or(Outcome::Response(response, server)),
                    None => {
                        self.label_fake_ip(id, &fake, message, response, effective.rewrite_ttl)
                            .await
                    }
                }
            }
            (_, outcome) => outcome,
        }
    }

    pub fn set_real_answers(&self, answers: Option<Arc<dyn RealAnswers>>) {
        *write(&self.real) = answers;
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
        let real = read(&self.real).clone()?;
        let source = query.metadata.map(|metadata| metadata.source.ip());
        match real.domain(&query.domain, source) {
            RealAnswer::Refuse => Some(Some(Outcome::Rejected {
                drop: false,
                response: Some(refused(message)),
                rule: None,
            })),
            RealAnswer::Drop => Some(Some(Outcome::Rejected {
                drop: true,
                response: None,
                rule: None,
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
            self.exchange_legacy(id, &query, message, gate.as_ref())
                .await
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
                Outcome::Rejected {
                    drop,
                    response,
                    rule,
                } => {
                    if let Some(rule) = rule {
                        log_refused(id, question, rule, drop);
                    }
                    Ok(response.map(|response| (response, None)))
                }
                Outcome::Failed(error) => Err(error),
            }
        };
        if let Err(error) = &answered {
            self.log_failure(id, question, error);
        }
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

    /// Tells of a client's query no upstream answered.
    fn log_failure(&self, id: usize, question: &Question, error: &str) {
        let name = question.name.to_ascii_lowercase().domain();
        let (upstream, error) = match Failure::of(error) {
            Some(failure) => {
                let chosen = match failure.rule {
                    Some(rule) => format!("dns.rules[{rule}]"),
                    None => "dns.final".to_string(),
                };
                let (upstream, error) = (failure.upstream, failure.error);
                (
                    upstream,
                    format!("{chosen}, upstream `{upstream}`: {error}"),
                )
            }
            None => ("", error.to_string()),
        };
        let line = format!("{}: {error}", client_query(id, question));
        if lock(&self.told).first(&name, upstream, Instant::now()) {
            warn!("{line}");
        } else {
            debug!("{line}");
        }
    }

    fn record_reverse(&self, response: &Message, server: Option<&Server>) {
        let Some(reverse) = &self.reverse else { return };
        if server.is_some_and(|server| server.transport.fake_ip().is_some()) {
            return;
        }
        let mut reverse = lock(reverse);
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
                Action::Reject { .. } => return (None, Some(index)),
                Action::FakeIp { .. } => {}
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
        gate: Option<&Gate<'_>>,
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
            if let Some(index) = rule
                && let Action::Reject { drop } = self.rules.rule(index).action
            {
                log_refused(id, &message.questions[0], index, drop);
                return Ok((!drop).then(|| (refused(message), None)));
            }
            let server = server.expect("a rule without an answer of its own has a server");
            // Blocked before the upstream hears the name, as outside the legacy mode.
            if let Some(answer) = gate.and_then(|gate| gate.check(self, Some(&server), rule)) {
                return Ok(Some((answer, None)));
            }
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
                Err(error) => return Err(decided_by(rule, error)),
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
            if let Some(index) = rule
                && let Action::Reject { .. } = self.rules.rule(index).action
            {
                return Err("rejected".to_string());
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

    /// Walks the rules for a query without asking any server.
    pub fn explain(&self, query: &Query<'_>) -> Explained {
        let legacy = self.legacy();
        let mut steps = Vec::new();
        let decided = |steps: Vec<Step>, decision, rule, upstream: Option<&str>| Explained {
            legacy,
            steps,
            decision,
            rule,
            upstream: upstream.map(str::to_string),
            skip_adblock: self.skips_filter(rule, upstream.unwrap_or_default()),
        };
        for index in 0..self.rules.len() {
            let rule = self.rules.rule(index);
            let mut why = String::new();
            let matched = if legacy {
                self.rules.pre_match(index, query, Some(&mut why))
            } else {
                self.rules.matches(index, query, Some(&mut why))
            };
            steps.push(Step {
                index,
                rule: rule.description.clone(),
                action: rule.action.to_string(),
                matched,
                why,
            });
            if !matched {
                continue;
            }
            let mut upstream = None;
            let decision = match &rule.action {
                Action::RouteOptions(_) | Action::FakeIp { .. } => continue,
                Action::Route { server, .. } => match self.servers.get(server) {
                    None => continue,
                    Some(found) if legacy && self.rules.with_address_limit(index) => {
                        upstream = Some(server.as_str());
                        format!(
                            "server {server} ({}), if its answer passes the rule's address conditions",
                            found.transport.kind()
                        )
                    }
                    Some(found) => {
                        upstream = Some(server.as_str());
                        format!("server {server} ({})", found.transport.kind())
                    }
                },
                Action::Reject { drop: false } => "reject: refused".to_string(),
                Action::Reject { drop: true } => "reject: dropped".to_string(),
            };
            return decided(steps, decision, Some(index), upstream);
        }
        let default = format!(
            "server {} ({}, dns.final: no rule decided)",
            self.default.tag(),
            self.default.transport.kind()
        );
        decided(steps, default, None, Some(self.default.tag()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dead_upstream_is_told_of_now_and_then() {
        let mut told = Told::default();
        let start = Instant::now();
        assert!(told.first("a.example", "isp", start));
        assert!(!told.first("a.example", "isp", start + Duration::from_secs(59)));
        assert!(told.first("a.example", "other", start));
        let names = (0..20).map(|n| format!("{n}.example"));
        let first = names.filter(|name| told.first(name, "isp", start)).count();
        assert_eq!(first, Told::PER_UPSTREAM - 1);
        assert!(told.first("a.example", "isp", start + Told::EVERY));
        for n in 0..1000 {
            told.first("b.example", &n.to_string(), start + Told::EVERY);
        }
        assert_eq!(told.0.len(), Told::CAPACITY);
    }
}
